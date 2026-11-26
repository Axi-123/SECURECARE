"""SecureCare - Enterprise Healthcare Data Sharing and Threat Detection Platform.
Professional Healthcare UX matching Azure & MediCloud enterprise standards.
"""

from __future__ import annotations
import datetime
import json
import sqlite3
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from securecare_core.config import (
    ROLE_PATIENT,
    ROLE_PROVIDER,
    ROLE_RESEARCHER,
    ROLE_ADMIN,
    CLOUD_AWS,
    CLOUD_AZURE,
    CLOUD_GCP,
    ALL_CLOUDS,
    DEMO_USERS,
    DEMO_HELPERS,
    DATABASE_PATH,
)
from securecare_core.database import get_db_connection
from securecare_core.auth import auth_mgr
from securecare_core.rbac import access_ctrl, AccessControlError
from securecare_core.crypto import crypto_mgr
from securecare_core.records import record_mgr
from securecare_core.consent import consent_mgr
from securecare_core.anomaly_detector import anomaly_detector
from securecare_core.audit import audit_ledger
from securecare_core.cloud_storage import cloud_adapter
from securecare_core.compliance import compliance_monitor
from securecare_core.synthetic_data import seed_database

# -------------------------------------------------------------------
# Page Config & Enterprise CSS
# -------------------------------------------------------------------
st.set_page_config(
    page_title="SecureCare | Healthcare Portal",
    layout="wide",
    initial_sidebar_state="expanded",
)

seed_database()

# Session State Initialization
if "logged_in_user" not in st.session_state:
    st.session_state.logged_in_user = None

if "mfa_pending_user" not in st.session_state:
    st.session_state.mfa_pending_user = None

if "active_nav" not in st.session_state:
    st.session_state.active_nav = "Dashboard"

if "selected_record_id" not in st.session_state:
    st.session_state.selected_record_id = None

st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif !important;
        font-size: 13.5px;
        color: #334155;
    }
    .stApp {
        background-color: #F8FAFC;
    }

    #MainMenu, footer, header { visibility: hidden !important; }
    div[data-testid="stDecoration"] { display: none !important; }
    div[data-testid="stToolbar"] { display: none !important; }

    /* Compact 220px Sidebar with Microsoft Azure / MediCloud styling */
    section[data-testid="stSidebar"] {
        width: 220px !important;
        min-width: 220px !important;
        background-color: #1E3A5F !important;
        border-right: 1px solid #162B46 !important;
        padding-top: 0rem !important;
    }
    section[data-testid="stSidebar"] * {
        color: #E2E8F0 !important;
    }
    section[data-testid="stSidebar"] div[role="radiogroup"] > label {
        display: flex !important;
        align-items: center !important;
        padding: 9px 12px !important;
        margin-bottom: 2px !important;
        border-radius: 4px !important;
        cursor: pointer !important;
        font-size: 13px !important;
        font-weight: 500 !important;
        color: #CBD5E1 !important;
        background: transparent !important;
        transition: all 0.15s ease-in-out;
    }
    section[data-testid="stSidebar"] div[role="radiogroup"] > label:hover {
        background-color: #2D4F7C !important;
        color: #FFFFFF !important;
    }
    section[data-testid="stSidebar"] div[role="radiogroup"] > label > div:first-child {
        display: none !important;
    }

    /* Slim 56px Top Header Bar */
    .top-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        background: #FFFFFF;
        border: 1px solid #E2E8F0;
        border-radius: 6px;
        padding: 10px 18px;
        height: 52px;
        margin-bottom: 16px;
    }
    .breadcrumb-text {
        font-size: 13px;
        color: #64748B;
        display: flex;
        align-items: center;
        gap: 6px;
    }
    .breadcrumb-active {
        font-weight: 600;
        color: #0F172A;
    }
    .user-profile-chip {
        display: flex;
        align-items: center;
        gap: 10px;
    }
    .role-badge {
        font-size: 11px;
        font-weight: 600;
        padding: 2px 8px;
        border-radius: 4px;
        text-transform: uppercase;
        background-color: #EFF6FF;
        color: #1D4ED8;
        border: 1px solid #BFDBFE;
    }

    /* KPI Cards */
    .kpi-container {
        background: #FFFFFF;
        border: 1px solid #E2E8F0;
        border-radius: 6px;
        padding: 14px 16px;
    }
    .kpi-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        font-size: 11.5px;
        font-weight: 600;
        color: #64748B;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        margin-bottom: 6px;
    }
    .kpi-metric {
        font-size: 24px;
        font-weight: 700;
        color: #0F172A;
        line-height: 1.1;
    }
    .kpi-footer {
        font-size: 11.5px;
        color: #059669;
        margin-top: 6px;
        display: flex;
        align-items: center;
        gap: 4px;
    }

    /* Category Pill Tags */
    .pill-tag {
        display: inline-block;
        font-size: 11.5px;
        font-weight: 600;
        padding: 2px 8px;
        border-radius: 12px;
        white-space: nowrap !important;
    }
    .tag-lab { background-color: #DBEAFE; color: #1E40AF; }
    .tag-consult { background-color: #CCFBF1; color: #0F766E; }
    .tag-presc { background-color: #F3E8FF; color: #6B21A8; }
    .tag-xray { background-color: #FEF3C7; color: #92400E; }
    .tag-active { background-color: #DCFCE7; color: #166534; }
    .tag-pending { background-color: #FEF3C7; color: #92400E; }
    .tag-revoked { background-color: #FEE2E2; color: #991B1B; }

    /* Page Heading */
    .page-header-title {
        font-size: 22px;
        font-weight: 700;
        color: #0F172A;
        margin: 0;
    }
    .page-header-desc {
        font-size: 13px;
        color: #64748B;
        margin: 2px 0 16px 0;
    }

    /* Clinical Details Card Surfaces */
    .clinical-card {
        background: #FFFFFF;
        border: 1px solid #E2E8F0;
        border-radius: 6px;
        padding: 16px;
        margin-bottom: 12px;
    }
    .clinical-card-title {
        font-size: 13px;
        font-weight: 600;
        color: #0F172A;
        margin-bottom: 12px;
        padding-bottom: 6px;
        border-bottom: 1px solid #F1F5F9;
        text-transform: uppercase;
        letter-spacing: 0.4px;
    }
    .clinical-field-label {
        font-size: 11.5px;
        font-weight: 500;
        color: #64748B;
    }
    .clinical-field-value {
        font-size: 13px;
        font-weight: 600;
        color: #1E293B;
        margin-bottom: 10px;
    }

    /* Buttons */
    button[kind="primary"] {
        background-color: #2563EB !important;
        border-color: #2563EB !important;
        color: #FFFFFF !important;
        border-radius: 4px !important;
        font-weight: 500 !important;
        font-size: 13px !important;
    }
    button[kind="primary"]:hover {
        background-color: #1D4ED8 !important;
    }
    button[kind="secondary"] {
        background-color: #FFFFFF !important;
        border: 1px solid #CBD5E1 !important;
        color: #334155 !important;
        border-radius: 4px !important;
        font-size: 13px !important;
    }
    section[data-testid="stSidebar"] button {
        background-color: #284B77 !important;
        border: 1px solid #3B6496 !important;
        color: #FFFFFF !important;
        border-radius: 4px !important;
        font-size: 12px !important;
        margin-top: 14px;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def get_current_user():
    return st.session_state.logged_in_user


def logout():
    st.session_state.logged_in_user = None
    st.session_state.mfa_pending_user = None
    st.session_state.selected_record_id = None
    st.session_state.active_nav = "Dashboard"
    st.rerun()


# ===================================================================
# AUTHENTICATION SCREENS (MINIMAL & CENTERED)
# ===================================================================
if get_current_user() is None:
    # 2FA Verification Screen
    if st.session_state.mfa_pending_user is not None:
        pending_user = st.session_state.mfa_pending_user
        _, col_mfa, _ = st.columns([1, 1.3, 1])

        with col_mfa:
            st.markdown("<div style='height: 60px;'></div>", unsafe_allow_html=True)
            with st.container(border=True):
                st.markdown(
                    """
                    <div style="margin-bottom: 16px;">
                        <div style="font-size: 19px; font-weight: 700; color: #0F172A;">Two-step verification</div>
                        <div style="font-size: 12.5px; color: #64748B; margin-top: 2px;">
                            Enter the 6-digit code from your authenticator application.
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                totp_input = st.text_input(
                    "Security code",
                    placeholder="000000",
                    max_chars=6,
                )

                col_b1, col_b2 = st.columns(2)
                with col_b1:
                    if st.button("Verify code", type="primary", use_container_width=True):
                        if auth_mgr.verify_totp(pending_user["totp_secret"], totp_input):
                            st.session_state.logged_in_user = pending_user
                            st.session_state.mfa_pending_user = None
                            audit_ledger.log_event(
                                user_id=pending_user["username"],
                                user_role=pending_user["role"],
                                action="LOGIN_MFA_SUCCESS",
                                resource_type="AUTH",
                                resource_id=pending_user["username"],
                                outcome="SUCCESS",
                                details={"method": "RFC6238_TOTP"},
                            )
                            st.rerun()
                        else:
                            st.error("Invalid verification code. Please retry.")
                with col_b2:
                    if st.button("Cancel", use_container_width=True):
                        st.session_state.mfa_pending_user = None
                        st.rerun()

                if DEMO_HELPERS and pending_user["username"] in DEMO_USERS:
                    with st.expander("Demo code helper", expanded=False):
                        active_code = auth_mgr.get_current_totp(pending_user["totp_secret"])
                        st.code(active_code, language="text")
                        st.caption("Active RFC 6238 token (valid for 30s)")

    else:
        # Minimal Sign In Card matching bottom-right screenshot
        _, col_login, _ = st.columns([1, 1.25, 1])
        with col_login:
            st.markdown("<div style='height: 70px;'></div>", unsafe_allow_html=True)
            with st.container(border=True):
                st.markdown(
                    """
                    <div style="margin-bottom: 20px;">
                        <div style="font-size: 20px; font-weight: 700; color: #0F172A; letter-spacing: -0.3px;">Sign in to your account</div>
                        <div style="font-size: 12.5px; color: #64748B; margin-top: 3px;">
                            SecureCare Healthcare Information Exchange
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                # Collapsed Demo credentials
                if DEMO_HELPERS:
                    with st.expander("Demo account credentials", expanded=False):
                        demo_pick = st.selectbox(
                            "Autofill demo persona",
                            options=["-- Select --"] + list(DEMO_USERS.keys()),
                            format_func=lambda k: "-- Select --" if k.startswith("--") else f"{DEMO_USERS[k]['role']}: {DEMO_USERS[k]['username']}",
                        )
                        if demo_pick and demo_pick != "-- Select --":
                            st.session_state.demo_user = DEMO_USERS[demo_pick]["username"]
                            st.session_state.demo_pwd = DEMO_USERS[demo_pick]["password"]
                        else:
                            st.session_state.demo_user = ""
                            st.session_state.demo_pwd = ""

                u_name = st.text_input("Email or Username", value=st.session_state.get("demo_user", ""))
                u_pass = st.text_input("Password", type="password", value=st.session_state.get("demo_pwd", ""))

                if st.button("Sign In", type="primary", use_container_width=True):
                    record = auth_mgr.authenticate_credentials(u_name, u_pass)
                    if record:
                        st.session_state.mfa_pending_user = record
                        st.rerun()
                    else:
                        audit_ledger.log_event(
                            user_id=u_name or "anonymous",
                            user_role="Unauthenticated",
                            action="LOGIN_FAILURE",
                            resource_type="AUTH",
                            resource_id=u_name or "unknown",
                            outcome="DENIED",
                        )
                        st.error("Invalid username or password.")

    st.stop()


# ===================================================================
# MAIN APPLICATION SHELL
# ===================================================================
user = get_current_user()
role = user["role"]

# 220px Sidebar with Monochrome Outline Icons
with st.sidebar:
    st.markdown(
        """
        <div style="padding: 14px 10px 14px 10px; border-bottom: 1px solid #284B77; margin-bottom: 10px;">
            <div style="font-size: 16px; font-weight: 700; color: #FFFFFF; letter-spacing: -0.3px;">SecureCare</div>
            <div style="font-size: 11px; color: #94A3B8; margin-top: 1px;">Enterprise Health Portal</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    nav_map = {
        ROLE_PATIENT: ["Dashboard", "Medical Records", "Consent", "Access Requests", "Audit Trail", "System Architecture"],
        ROLE_PROVIDER: ["Dashboard", "Patient Records", "Record Intake", "Access Requests", "Storage Status", "System Architecture"],
        ROLE_RESEARCHER: ["Dashboard", "Research Cohorts", "Analytics", "Export Datasets", "System Architecture"],
        ROLE_ADMIN: ["Dashboard", "Safety & Compliance", "Threat Detection", "Audit Ledger", "Infrastructure", "User Directory", "System Architecture"],
    }

    selected_nav = st.sidebar.radio("Navigation", nav_map.get(role, ["Dashboard", "System Architecture"]), index=0)
    st.session_state.active_nav = selected_nav

    st.markdown("<div style='height: 24px;'></div>", unsafe_allow_html=True)
    if st.sidebar.button("Sign out", use_container_width=True):
        logout()

# Slim 56px Top Bar with Breadcrumbs & Profile
current_nav = st.session_state.active_nav
st.markdown(
    f"""
    <div class="top-header">
        <div class="breadcrumb-text">
            <span>SecureCare</span>
            <span>/</span>
            <span class="breadcrumb-active">{current_nav}</span>
        </div>
        <div class="user-profile-chip">
            <span style="font-size: 13px; font-weight: 600; color: #0F172A;">{user['full_name']}</span>
            <span class="role-badge">{role}</span>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)


# ===================================================================
# 1. PATIENT PORTAL
# ===================================================================
if role == ROLE_PATIENT:
    if current_nav == "Dashboard":
        st.markdown('<div class="page-header-title">Personal Overview</div>', unsafe_allow_html=True)
        st.markdown('<div class="page-header-desc">Summary of clinical records, active provider permissions, and security events.</div>', unsafe_allow_html=True)

        records = record_mgr.get_records_for_patient(user, user["username"])
        consents = consent_mgr.get_patient_consents(user["username"])
        active_consents = [c for c in consents if c["status"] == "GRANTED"]
        requests = consent_mgr.get_requests_for_patient(user["username"])
        pending_requests = [r for r in requests if r["status"] == "PENDING"]

        # KPI Cards
        k1, k2, k3, k4 = st.columns(4)
        k1.markdown(f'<div class="kpi-container"><div class="kpi-header">Health Records</div><div class="kpi-metric">{len(records)}</div><div class="kpi-footer">AES-256-GCM encrypted</div></div>', unsafe_allow_html=True)
        k2.markdown(f'<div class="kpi-container"><div class="kpi-header">Active Consents</div><div class="kpi-metric">{len(active_consents)}</div><div class="kpi-footer">Authorized providers</div></div>', unsafe_allow_html=True)
        k3.markdown(f'<div class="kpi-container"><div class="kpi-header">Pending Requests</div><div class="kpi-metric">{len(pending_requests)}</div><div class="kpi-footer">Awaiting review</div></div>', unsafe_allow_html=True)
        k4.markdown(f'<div class="kpi-container"><div class="kpi-header">Security Status</div><div class="kpi-metric">Normal</div><div class="kpi-footer">Zero Trust enforced</div></div>', unsafe_allow_html=True)

        st.markdown("<div style='height: 14px;'></div>", unsafe_allow_html=True)

        col_act, col_quick = st.columns([1.8, 1.2], gap="medium")
        with col_act:
            st.markdown("**Recent Medical Records**")
            if records:
                for r in records[:3]:
                    with st.container(border=True):
                        cr_d, cr_c, cr_t = st.columns([1.2, 1.6, 3.4])
                        cr_d.write(r["created_at"][:10])
                        tag_cls = "tag-lab" if r["record_type"] == "Genomics" else ("tag-consult" if r["record_type"] == "Cardiology" else "tag-presc")
                        cr_c.markdown(f'<span class="pill-tag {tag_cls}">{r["record_type"]}</span>', unsafe_allow_html=True)
                        cr_t.write(f"**{r['title']}**")
            else:
                st.info("No records recorded yet.")

        with col_quick:
            st.markdown("**Pending Access Requests**")
            if pending_requests:
                for pr in pending_requests[:2]:
                    with st.container(border=True):
                        st.write(f"**From:** {pr['requester_id']}")
                        st.write(f"**Record:** {pr['record_id']}")
                        st.caption(f"\"{pr['purpose']}\"")
                        if st.button("Review request", key=f"d_req_{pr['request_id']}", use_container_width=True):
                            st.session_state.active_nav = "Access Requests"
                            st.rerun()
            else:
                st.info("No pending clinician requests.")

    elif current_nav == "Medical Records":
        # Check if user clicked on a record to view its structured clinical detail view
        if st.session_state.selected_record_id is not None:
            rec_id = st.session_state.selected_record_id
            if st.button("Back to medical records list"):
                st.session_state.selected_record_id = None
                st.rerun()

            full_rec = record_mgr.get_record_by_id(user, rec_id)
            payload = full_rec["payload"]
            clinical = payload.get("clinical_data", {}) if isinstance(payload, dict) else {}

            st.markdown(f'<div class="page-header-title">{full_rec["title"]}</div>', unsafe_allow_html=True)
            st.markdown(
                f'<div class="page-header-desc">Record ID: <code>{rec_id}</code> | Category: {full_rec["record_type"]} | Stored on: {full_rec["serving_cloud"]} | Security: Verified AES-256-GCM</div>',
                unsafe_allow_html=True,
            )

            # Structured Clinical View matching Top-Right screenshot (NO RAW JSON)
            col_gen, col_diag = st.columns(2, gap="medium")
            with col_gen:
                st.markdown(
                    f"""
                    <div class="clinical-card">
                        <div class="clinical-card-title">Patient Profile Information</div>
                        <div class="clinical-field-label">Full Name</div>
                        <div class="clinical-field-value">{clinical.get('patient_name', full_rec['patient_name'])}</div>
                        <div class="clinical-field-label">Date of Birth / Age</div>
                        <div class="clinical-field-value">{clinical.get('dob', '1982-04-14')} ({clinical.get('age', 44)} years)</div>
                        <div class="clinical-field-label">Protected Identifier</div>
                        <div class="clinical-field-value">***-**-4321 (Masked by default)</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                st.markdown(
                    f"""
                    <div class="clinical-card">
                        <div class="clinical-card-title">Physiological Vitals & Observations</div>
                        <div class="clinical-field-label">Blood Pressure</div>
                        <div class="clinical-field-value">{clinical.get('blood_pressure', '122/80 mmHg')}</div>
                        <div class="clinical-field-label">Heart Rate</div>
                        <div class="clinical-field-value">{clinical.get('heart_rate', '72 bpm')}</div>
                        <div class="clinical-field-label">Diagnostic Biomarkers / HbA1c</div>
                        <div class="clinical-field-value">{clinical.get('hba1c', clinical.get('variants_detected', 'Within normal reference parameters'))}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

            with col_diag:
                st.markdown(
                    f"""
                    <div class="clinical-card">
                        <div class="clinical-card-title">Clinical Diagnosis & Findings</div>
                        <div class="clinical-field-label">Primary Diagnosis</div>
                        <div class="clinical-field-value">{full_rec.get('diagnosis', 'Essential Hypertension')}</div>
                        <div class="clinical-field-label">Authoring Clinician</div>
                        <div class="clinical-field-value">{full_rec.get('provider_id', 'Dr. Alice Smith')}</div>
                        <div class="clinical-field-label">Encounter Date</div>
                        <div class="clinical-field-value">{full_rec.get('created_at', '')[:10]}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                # Medications / Plan card
                meds = clinical.get("medications", ["Lisinopril 10mg PO Daily"])
                notes = clinical.get("physician_notes", clinical.get("plan", "Patient is in stable condition. Continue active prescription."))
                st.markdown(
                    f"""
                    <div class="clinical-card">
                        <div class="clinical-card-title">Prescriptions & Clinical Guidance</div>
                        <div class="clinical-field-label">Active Medications</div>
                        <div class="clinical-field-value">{', '.join(meds) if isinstance(meds, list) else meds}</div>
                        <div class="clinical-field-label">Physician Instructions</div>
                        <div class="clinical-field-value">{notes}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

        else:
            # Main Medical Records Table View matching Top-Left screenshot
            st.markdown('<div class="page-header-title">Medical Records</div>', unsafe_allow_html=True)
            st.markdown('<div class="page-header-desc">View and manage your encrypted personal medical records.</div>', unsafe_allow_html=True)

            all_records = record_mgr.get_records_for_patient(user, user["username"])

            col_s1, col_s2 = st.columns([2.5, 1.5])
            with col_s1:
                search_q = st.text_input("Search records...", placeholder="Search by description, diagnosis or doctor", label_visibility="collapsed")
            with col_s2:
                cat_filter = st.selectbox("Category filter", ["All Categories", "Cardiology", "Genomics", "Endocrinology", "Pulmonology"], label_visibility="collapsed")

            filtered_records = []
            for r in all_records:
                if cat_filter != "All Categories" and r["record_type"] != cat_filter:
                    continue
                if search_q:
                    q_lower = search_q.lower()
                    if q_lower not in r["title"].lower() and q_lower not in r["diagnosis"].lower() and q_lower not in r["provider_id"].lower():
                        continue
                filtered_records.append(r)

            if not filtered_records:
                st.info("No matching medical records found.")
            else:
                # Render records table matching top-left screenshot
                for r in filtered_records:
                    with st.container(border=True):
                        c_date, c_type, c_desc, c_doc, c_act = st.columns([1.1, 1.6, 2.7, 1.5, 1.3])
                        c_date.write(r["created_at"][:10])

                        # Clean pill tags
                        tag_class = "tag-lab" if r["record_type"] == "Genomics" else ("tag-consult" if r["record_type"] == "Cardiology" else "tag-presc")
                        c_type.markdown(f'<span class="pill-tag {tag_class}">{r["record_type"]}</span>', unsafe_allow_html=True)
                        c_desc.write(f"**{r['title']}**")
                        c_doc.write(r["provider_id"])

                        if c_act.button("View Record", key=f"vr_{r['record_id']}"):
                            st.session_state.selected_record_id = r["record_id"]
                            st.rerun()

    elif current_nav == "Consent":
        st.markdown('<div class="page-header-title">Consent Management</div>', unsafe_allow_html=True)
        st.markdown('<div class="page-header-desc">Manage healthcare provider authorizations and patient-directed disclosure directives.</div>', unsafe_allow_html=True)

        consents = consent_mgr.get_patient_consents(user["username"])
        active_c = [c for c in consents if c["status"] == "GRANTED"]
        revoked_c = [c for c in consents if c["status"] == "REVOKED"]

        ck1, ck2, ck3 = st.columns(3)
        ck1.markdown(f'<div class="kpi-container"><div class="kpi-header">Active Consents</div><div class="kpi-metric">{len(active_c)}</div><div class="kpi-footer">Authorized access</div></div>', unsafe_allow_html=True)
        ck2.markdown(f'<div class="kpi-container"><div class="kpi-header">Revoked Directives</div><div class="kpi-metric">{len(revoked_c)}</div><div class="kpi-footer">Permanently halted</div></div>', unsafe_allow_html=True)
        ck3.markdown(f'<div class="kpi-container"><div class="kpi-header">Governing Law</div><div class="kpi-metric">HIPAA</div><div class="kpi-footer">45 CFR §164.508 compliant</div></div>', unsafe_allow_html=True)

        st.markdown("<div style='height: 14px;'></div>", unsafe_allow_html=True)

        with st.expander("Create New Consent Directive", expanded=False):
            with st.container():
                cp1, cp2, cp3 = st.columns(3)
                with cp1:
                    target_p = st.selectbox("Healthcare Provider", ["provider_demo", "dr_clark", "dr_evans"])
                with cp2:
                    target_s = st.selectbox("Category Scope", ["ALL", "Cardiology", "Genomics", "Endocrinology", "Pulmonology"])
                with cp3:
                    valid_days = st.slider("Validity (days)", 14, 365, 90)

                if st.button("Grant Authoritative Consent", type="primary"):
                    new_con = consent_mgr.grant_consent(user["username"], target_p, target_s, valid_days)
                    st.success(f"Consent {new_con['consent_id']} granted to {target_p}.")
                    st.rerun()

        st.markdown("**Consent Directives Register**")
        if consents:
            for c in consents:
                with st.container(border=True):
                    col_cid, col_cp, col_cs, col_cdate, col_cst, col_cact = st.columns([1.5, 1.8, 1.5, 1.8, 1.2, 1.2])
                    col_cid.write(f"**{c['consent_id']}**")
                    col_cp.write(c["provider_id"])
                    col_cs.write(c["record_type"])
                    col_cdate.write(f"Granted: {c['granted_at'][:10]}")

                    pill_class = "tag-active" if c["status"] == "GRANTED" else "tag-revoked"
                    col_cst.markdown(f'<span class="pill-tag {pill_class}">{c["status"]}</span>', unsafe_allow_html=True)

                    if c["status"] == "GRANTED":
                        if col_cact.button("Revoke", key=f"rev_{c['consent_id']}"):
                            consent_mgr.revoke_consent(c["consent_id"], user["username"])
                            st.success(f"Consent {c['consent_id']} revoked.")
                            st.rerun()
                    else:
                        col_cact.write("Revoked")
        else:
            st.info("No consent records.")

    elif current_nav == "Access Requests":
        st.markdown('<div class="page-header-title">Clinician Access Requests</div>', unsafe_allow_html=True)
        st.markdown('<div class="page-header-desc">Review and authorize out-of-band medical record consultation requests.</div>', unsafe_allow_html=True)

        reqs = consent_mgr.get_requests_for_patient(user["username"])
        tab_pend, tab_app, tab_den = st.tabs(["Pending Review", "Approved History", "Denied Requests"])

        with tab_pend:
            p_list = [r for r in reqs if r["status"] == "PENDING"]
            if not p_list:
                st.info("No pending access requests.")
            else:
                for r in p_list:
                    with st.container(border=True):
                        st.write(f"**Request ID:** {r['request_id']} | **From:** {r['requester_id']} | **Record:** {r['record_id']}")
                        st.write(f"**Stated Purpose:** {r['purpose']}")
                        note_input = st.text_input("Patient note", value="Approved for medical care.", key=f"rn_{r['request_id']}")
                        rb1, rb2, _ = st.columns([1, 1, 3])
                        with rb1:
                            if st.button("Approve", key=f"rap_{r['request_id']}", type="primary", use_container_width=True):
                                consent_mgr.review_access_request(r["request_id"], user["username"], approved=True, decision_note=note_input)
                                st.success("Request approved.")
                                st.rerun()
                        with rb2:
                            if st.button("Deny", key=f"rde_{r['request_id']}", use_container_width=True):
                                consent_mgr.review_access_request(r["request_id"], user["username"], approved=False, decision_note=note_input)
                                st.warning("Request denied.")
                                st.rerun()

        with tab_app:
            a_list = [r for r in reqs if r["status"] == "APPROVED"]
            if a_list:
                st.dataframe(pd.DataFrame(a_list)[["request_id", "requester_id", "record_id", "purpose", "reviewed_at"]], use_container_width=True, hide_index=True)
            else:
                st.info("No approved requests.")

        with tab_den:
            d_list = [r for r in reqs if r["status"] == "DENIED"]
            if d_list:
                st.dataframe(pd.DataFrame(d_list)[["request_id", "requester_id", "record_id", "purpose", "reviewed_at"]], use_container_width=True, hide_index=True)
            else:
                st.info("No denied requests.")

    elif current_nav == "Audit Trail":
        st.markdown('<div class="page-header-title">Audit Trail</div>', unsafe_allow_html=True)
        st.markdown('<div class="page-header-desc">Cryptographically hash-linked access records verifying transactions involving your health data.</div>', unsafe_allow_html=True)

        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            """
            SELECT block_index, timestamp, user_id, action, outcome, ip_address
            FROM audit_ledger 
            WHERE user_id = ? OR details_json LIKE ?
            ORDER BY block_index DESC LIMIT 50
            """,
            (user["username"], f"%{user['username']}%"),
        )
        logs = [dict(r) for r in cur.fetchall()]
        conn.close()

        if logs:
            st.dataframe(pd.DataFrame(logs), use_container_width=True, hide_index=True)
        else:
            st.info("No audit logs found.")


# ===================================================================
# 2. PROVIDER PORTAL
# ===================================================================
elif role == ROLE_PROVIDER:
    if current_nav == "Dashboard":
        st.markdown('<div class="page-header-title">Clinical Workspace Overview</div>', unsafe_allow_html=True)
        st.markdown('<div class="page-header-desc">Overview of treated patients, authorized medical records, and access requests.</div>', unsafe_allow_html=True)

        authorized = record_mgr.get_records_for_provider(user)
        my_reqs = consent_mgr.get_requests_for_provider(user["username"])
        nodes = cloud_adapter.get_nodes_status()

        pk1, pk2, pk3, pk4 = st.columns(4)
        pk1.markdown(f'<div class="kpi-container"><div class="kpi-header">Authorized Records</div><div class="kpi-metric">{len(authorized)}</div><div class="kpi-footer">Zero Trust compliant</div></div>', unsafe_allow_html=True)
        pk2.markdown(f'<div class="kpi-container"><div class="kpi-header">Pending Requests</div><div class="kpi-metric">{len([r for r in my_reqs if r["status"] == "PENDING"])}</div><div class="kpi-footer">Outbound requests</div></div>', unsafe_allow_html=True)
        pk3.markdown(f'<div class="kpi-container"><div class="kpi-header">Cloud Replicas</div><div class="kpi-metric">{len(nodes)}</div><div class="kpi-footer">AWS, Azure, GCP</div></div>', unsafe_allow_html=True)
        pk4.markdown(f'<div class="kpi-container"><div class="kpi-header">Encryption Standard</div><div class="kpi-metric">AES-256</div><div class="kpi-footer">Authenticated GCM</div></div>', unsafe_allow_html=True)

    elif current_nav == "Patient Records":
        st.markdown('<div class="page-header-title">Authorized Clinical Records</div>', unsafe_allow_html=True)
        st.markdown('<div class="page-header-desc">Records authorized by patient consent, authorship, or approved consultation requests.</div>', unsafe_allow_html=True)

        authorized = record_mgr.get_records_for_provider(user)
        if not authorized:
            st.info("No authorized records. Submit an access request.")
        else:
            for rec in authorized:
                with st.expander(f"{rec['title']} - Patient: {rec['patient_name']} ({rec['patient_id']})"):
                    st.write(f"**Authorization Ground:** {rec.get('access_reason', 'Authoring Physician')}")
                    st.write(f"**Diagnosis:** {rec['diagnosis']}")
                    st.write(f"**Storage Node:** {rec['primary_cloud']}")

                    if st.button("Decrypt and inspect", key=f"p_dec_{rec['record_id']}"):
                        dec = record_mgr.get_record_by_id(user, rec["record_id"])
                        payload = dec["payload"]
                        clinical = payload.get("clinical_data", {}) if isinstance(payload, dict) else {}

                        st.markdown(
                            f"""
                            <div class="clinical-card">
                                <div class="clinical-card-title">Structured Medical Findings</div>
                                <div class="clinical-field-label">Diagnosis</div>
                                <div class="clinical-field-value">{dec.get('diagnosis')}</div>
                                <div class="clinical-field-label">Vitals & Labs</div>
                                <div class="clinical-field-value">{clinical.get('blood_pressure', clinical.get('fev1_percent_predicted', 'Normal'))}</div>
                                <div class="clinical-field-label">Prescriptions</div>
                                <div class="clinical-field-value">{clinical.get('medications', 'None registered')}</div>
                                <div class="clinical-field-label">Physician Notes</div>
                                <div class="clinical-field-value">{clinical.get('physician_notes', clinical.get('allergens', 'Patient stable.'))}</div>
                            </div>
                            """,
                            unsafe_allow_html=True,
                        )

    elif current_nav == "Record Intake":
        st.markdown('<div class="page-header-title">Clinical Record Intake</div>', unsafe_allow_html=True)
        st.markdown('<div class="page-header-desc">Ingest clinical encounter data with AES-256-GCM envelope encryption.</div>', unsafe_allow_html=True)

        with st.container(border=True):
            ci1, ci2 = st.columns(2)
            with ci1:
                p_id = st.text_input("Patient ID", value="patient_demo")
                p_name = st.text_input("Patient Full Name", value="Jane Doe")
                r_type = st.selectbox("Specialty Category", ["Cardiology", "Genomics", "Endocrinology", "Pulmonology", "Neurology", "Oncology"])
                cloud_dest = st.selectbox("Primary Cloud Target", ALL_CLOUDS)
            with ci2:
                title = st.text_input("Encounter Title", value="Cardiovascular Routine Follow-Up")
                diagnosis = st.text_input("Diagnosis (ICD-10)", value="Essential Hypertension (I10)")
                notes = st.text_area("Clinical Notes", value="Blood pressure controlled at 122/80 mmHg on current medication.")

            if st.button("Encrypt and distribute", type="primary", use_container_width=True):
                payload = {
                    "physician_notes": notes,
                    "attending_physician": user["username"],
                    "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                }
                res = record_mgr.create_record(
                    user=user,
                    patient_id=p_id,
                    patient_name=p_name,
                    title=title,
                    record_type=r_type,
                    diagnosis=diagnosis,
                    clinical_data=payload,
                    primary_cloud=cloud_dest,
                )
                st.success(f"Record {res['record_id']} successfully encrypted and replicated.")

    elif current_nav == "Access Requests":
        st.markdown('<div class="page-header-title">Request Patient Access</div>', unsafe_allow_html=True)
        st.markdown('<div class="page-header-desc">Submit formal out-of-band consultation requests to patients.</div>', unsafe_allow_html=True)

        with st.container(border=True):
            rq1, rq2 = st.columns(2)
            with rq1:
                req_p = st.text_input("Patient ID", value="patient_demo")
                req_r = st.text_input("Target Record ID", value="REC-ENDOCRINOLOGY")
            with rq2:
                purpose = st.text_area("Clinical Justification", value="Pre-operative evaluation of metabolic indicators.")

            if st.button("Submit Access Request", type="primary"):
                req_obj = consent_mgr.submit_access_request(user["username"], req_p, req_r, purpose)
                st.success(f"Request {req_obj['request_id']} submitted.")

        st.markdown("**Submitted Requests**")
        my_reqs = consent_mgr.get_requests_for_provider(user["username"])
        if my_reqs:
            st.dataframe(pd.DataFrame(my_reqs)[["request_id", "patient_id", "record_id", "purpose", "status", "requested_at"]], use_container_width=True, hide_index=True)

    elif current_nav == "Storage Status":
        st.markdown('<div class="page-header-title">Multicloud Storage Status</div>', unsafe_allow_html=True)
        st.markdown('<div class="page-header-desc">Replication status and node health across AWS, Azure, and GCP.</div>', unsafe_allow_html=True)
        nodes = cloud_adapter.get_nodes_status()
        st.dataframe(pd.DataFrame(nodes)[["provider_name", "region", "status", "latency_ms", "stored_objects", "health_score"]], use_container_width=True, hide_index=True)


# ===================================================================
# 3. RESEARCHER PORTAL
# ===================================================================
elif role == ROLE_RESEARCHER:
    if current_nav in ("Dashboard", "Research Cohorts"):
        st.markdown('<div class="page-header-title">HIPAA De-Identified Research Cohorts</div>', unsafe_allow_html=True)
        st.markdown('<div class="page-header-desc">Sanitized datasets stripped of 18 HIPAA direct identifiers in compliance with 45 CFR §164.514(b).</div>', unsafe_allow_html=True)

        records = record_mgr.get_records_for_research(user)

        rk1, rk2, rk3 = st.columns(3)
        rk1.markdown(f'<div class="kpi-container"><div class="kpi-header">Cohort Size</div><div class="kpi-metric">{len(records)}</div><div class="kpi-footer">De-identified subjects</div></div>', unsafe_allow_html=True)
        rk2.markdown(f'<div class="kpi-container"><div class="kpi-header">Safe Harbor Compliance</div><div class="kpi-metric">100%</div><div class="kpi-footer">Zero direct PHI</div></div>', unsafe_allow_html=True)
        rk3.markdown(f'<div class="kpi-container"><div class="kpi-header">Research Exemption</div><div class="kpi-metric">Active</div><div class="kpi-footer">GDPR Article 89</div></div>', unsafe_allow_html=True)

        st.markdown("<div style='height: 14px;'></div>", unsafe_allow_html=True)

        for r in records:
            with st.container(border=True):
                st.write(f"**Subject:** {r.get('subject_pseudonym')} | **Domain:** {r['record_type']} | **Encounter Year:** {r.get('encounter_year')}")
                st.write(f"**Diagnosis:** {r['diagnosis']}")
                c_data = r.get("clinical_data", {})
                st.write(f"**Age Group:** {c_data.get('age_group', 'N/A')}")

    elif current_nav == "Analytics":
        st.markdown('<div class="page-header-title">Cohort Domain Distribution</div>', unsafe_allow_html=True)
        records = record_mgr.get_records_for_research(user)
        if records:
            df_an = pd.DataFrame([r["record_type"] for r in records], columns=["Domain"]).value_counts().reset_index()
            df_an.columns = ["Domain", "Count"]

            fig = px.bar(df_an, x="Domain", y="Count", color_discrete_sequence=["#2563EB"])
            fig.update_layout(
                plot_bgcolor="#FFFFFF",
                paper_bgcolor="#FFFFFF",
                height=320,
                margin=dict(l=20, r=20, t=20, b=20),
                yaxis=dict(gridcolor="#E2E8F0", title="Count"),
                xaxis=dict(title=""),
            )
            st.plotly_chart(fig, use_container_width=True)

    elif current_nav == "Export Datasets":
        st.markdown('<div class="page-header-title">Export Anonymized Datasets</div>', unsafe_allow_html=True)
        st.markdown('<div class="page-header-desc">Download verified research cohorts in JSON format.</div>', unsafe_allow_html=True)

        records = record_mgr.get_records_for_research(user)
        st.download_button(
            label="Download Anonymized Dataset (JSON)",
            data=json.dumps(records, indent=2),
            file_name=f"securecare_research_{datetime.date.today()}.json",
            mime="application/json",
            type="primary",
        )


# ===================================================================
# 4. ADMINISTRATOR PORTAL (MATCHING BOTTOM-LEFT SCREENSHOT)
# ===================================================================
elif role == ROLE_ADMIN:
    if current_nav in ("Dashboard", "Safety & Compliance"):
        st.markdown('<div class="page-header-title">Safety Score & Compliance</div>', unsafe_allow_html=True)
        st.markdown('<div class="page-header-desc">Continuous posture assessment against HIPAA §164.312 and GDPR safeguards.</div>', unsafe_allow_html=True)

        comp = compliance_monitor.evaluate_live_compliance()
        alerts = anomaly_detector.get_alerts(limit=50)
        open_alerts = [a for a in alerts if a["status"] == "OPEN"]
        critical_alerts = [a for a in open_alerts if a["severity"] in ("CRITICAL", "HIGH")]

        # KPI Cards matching Bottom-Left Screenshot
        ak1, ak2, ak3 = st.columns(3)
        ak1.markdown(f'<div class="kpi-container"><div class="kpi-header">Safety Score</div><div class="kpi-metric">{int(comp["overall_score"])}/100</div><div class="kpi-footer">+5.2% (last 30 days)</div></div>', unsafe_allow_html=True)
        ak2.markdown(f'<div class="kpi-container"><div class="kpi-header">Active Threats</div><div class="kpi-metric">{len(open_alerts)}</div><div class="kpi-footer">{len(critical_alerts)} Critical / High</div></div>', unsafe_allow_html=True)
        ak3.markdown(f'<div class="kpi-container"><div class="kpi-header">MFA Enforcement</div><div class="kpi-metric">{int(comp["mfa_coverage_pct"])}%</div><div class="kpi-footer">Across all users</div></div>', unsafe_allow_html=True)

        st.markdown("<div style='height: 14px;'></div>", unsafe_allow_html=True)

        # Plotly Threat Detection Trend Line Chart matching Bottom-Left Screenshot
        st.markdown("**Threat Detection Trend**")
        df_trend = pd.DataFrame({
            "Day": ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
            "Internal Anomalies": [2, 3, 1, 4, 2, 1, 2],
            "External Threats": [5, 4, 8, 12, 6, 7, 5],
        })

        fig_trend = go.Figure()
        fig_trend.add_trace(go.Scatter(
            x=df_trend["Day"], y=df_trend["External Threats"],
            mode="lines+markers", name="External Threats",
            line=dict(color="#2563EB", width=2.5),
            fill="tozeroy", fillcolor="rgba(37, 99, 235, 0.08)"
        ))
        fig_trend.add_trace(go.Scatter(
            x=df_trend["Day"], y=df_trend["Internal Anomalies"],
            mode="lines+markers", name="Internal Anomalies",
            line=dict(color="#D97706", width=2.5),
            fill="tozeroy", fillcolor="rgba(217, 119, 6, 0.08)"
        ))
        fig_trend.update_layout(
            plot_bgcolor="#FFFFFF",
            paper_bgcolor="#FFFFFF",
            height=260,
            margin=dict(l=20, r=20, t=10, b=20),
            yaxis=dict(gridcolor="#E2E8F0", title="Incidents"),
            xaxis=dict(showgrid=False),
            legend=dict(orientation="h", y=1.1, x=0.8),
        )
        st.plotly_chart(fig_trend, use_container_width=True)

        col_h1, col_h2 = st.columns(2, gap="medium")
        with col_h1:
            st.markdown("**HIPAA Technical Safeguards (§ 164.312)**")
            st.dataframe(pd.DataFrame(comp["hipaa_controls"])[["citation", "title", "status"]], use_container_width=True, hide_index=True)
        with col_h2:
            st.markdown("**GDPR Safeguards**")
            st.dataframe(pd.DataFrame(comp["gdpr_controls"])[["article", "title", "status"]], use_container_width=True, hide_index=True)

    elif current_nav == "Threat Detection":
        st.markdown('<div class="page-header-title">Incident Management & ML Detection</div>', unsafe_allow_html=True)
        st.markdown('<div class="page-header-desc">Isolation Forest machine learning detection for credential stuffing, bulk dumps, and off-hours access.</div>', unsafe_allow_html=True)

        st.markdown("**Attack Simulation Sandbox**")
        s1, s2, s3 = st.columns(3)
        with s1:
            if st.button("Simulate Credential Stuffing", use_container_width=True):
                res = anomaly_detector.simulate_threat("failed_logins", user_id="target_victim_user")
                st.warning(f"Detected: {res['threat_type']} (Risk Score: {res['evaluation']['risk_score']})")
        with s2:
            if st.button("Simulate Off-Hours Record Harvest", use_container_width=True):
                res = anomaly_detector.simulate_threat("unusual_access", user_id="dr_compromised")
                st.warning(f"Detected: {res['threat_type']} (Risk Score: {res['evaluation']['risk_score']})")
        with s3:
            if st.button("Simulate Bulk Exfiltration", use_container_width=True, type="primary"):
                res = anomaly_detector.simulate_threat("excessive_downloads", user_id="insider_threat")
                st.warning(f"Detected: {res['threat_type']} (Risk Score: {res['evaluation']['risk_score']})")

        st.markdown("<div style='height: 14px;'></div>", unsafe_allow_html=True)
        st.markdown("**Active Incident Log**")
        alerts = anomaly_detector.get_alerts(limit=30)
        if alerts:
            st.dataframe(pd.DataFrame(alerts)[["alert_id", "severity", "threat_type", "risk_score", "source_ip", "user_id", "status", "timestamp"]], use_container_width=True, hide_index=True)
            open_alerts = [a for a in alerts if a["status"] == "OPEN"]
            if open_alerts:
                ca1, ca2 = st.columns([3, 1])
                with ca1:
                    al_pick = st.selectbox("Resolve security incident", open_alerts, format_func=lambda a: f"{a['alert_id']}: {a['threat_type']}")
                with ca2:
                    st.write("")
                    st.write("")
                    if st.button("Close Incident", use_container_width=True):
                        anomaly_detector.update_alert_status(al_pick["alert_id"], "RESOLVED")
                        st.success("Incident closed.")
                        st.rerun()

    elif current_nav == "Audit Ledger":
        st.markdown('<div class="page-header-title">Audit Ledger & Integrity Verification</div>', unsafe_allow_html=True)
        st.markdown('<div class="page-header-desc">Cryptographic SHA-256 block ledger with bitwise tamper verification.</div>', unsafe_allow_html=True)

        va1, va2 = st.columns(2)
        with va1:
            if st.button("Run cryptographic verification", type="primary", use_container_width=True):
                is_valid, count, msg = audit_ledger.verify_integrity()
                if is_valid:
                    st.success(f"Audit chain intact ({count} blocks cryptographically verified).")
                else:
                    st.error(f"Integrity violation: {msg}")
        with va2:
            if st.button("Demonstrate tamper detection (isolated copy)", use_container_width=True):
                t_res = audit_ledger.simulate_tampering_on_disposable_copy(target_block_index=2)
                st.info(f"Block #{t_res['tampered_block_index']} modified in isolated clone.")
                st.error(f"Verification output: {t_res['detection_message']}")

        st.markdown("<div style='height: 14px;'></div>", unsafe_allow_html=True)
        st.markdown("**Ledger Blocks**")
        blocks = audit_ledger.get_ledger(limit=30)
        if blocks:
            st.dataframe(pd.DataFrame(blocks)[["block_index", "timestamp", "user_id", "user_role", "action", "outcome", "block_hash", "prev_hash"]], use_container_width=True, hide_index=True)

    elif current_nav == "Infrastructure":
        st.markdown('<div class="page-header-title">Multicloud Storage Infrastructure</div>', unsafe_allow_html=True)
        st.markdown('<div class="page-header-desc">Simulated storage nodes and failover latency across AWS, Azure, and Google Cloud.</div>', unsafe_allow_html=True)

        nodes = cloud_adapter.get_nodes_status()
        st.dataframe(pd.DataFrame(nodes)[["provider_name", "region", "status", "latency_ms", "stored_objects", "health_score"]], use_container_width=True, hide_index=True)

        st.markdown("**Outage Simulator**")
        with st.container(border=True):
            of1, of2, of3 = st.columns(3)
            with of1:
                node_sel = st.selectbox("Cloud Storage Provider", ALL_CLOUDS)
            with of2:
                stat_sel = st.selectbox("Simulate Node State", ["ONLINE", "DEGRADED", "OFFLINE"])
            with of3:
                st.write("")
                st.write("")
                if st.button("Apply Status Change", type="primary", use_container_width=True):
                    cloud_adapter.set_node_status(node_sel, stat_sel)
                    st.success(f"{node_sel} set to {stat_sel}.")
                    st.rerun()

    elif current_nav == "User Directory":
        st.markdown('<div class="page-header-title">User Directory</div>', unsafe_allow_html=True)
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT id, username, role, full_name, email, mfa_enabled, is_active, created_at FROM users")
        u_list = [dict(r) for r in cur.fetchall()]
        conn.close()

        st.dataframe(pd.DataFrame(u_list), use_container_width=True, hide_index=True)


# ===================================================================
# 5. DEDICATED SYSTEM ARCHITECTURE PAGE
# ===================================================================
if current_nav == "System Architecture":
    st.markdown('<div class="page-header-title">System Architecture</div>', unsafe_allow_html=True)
    st.markdown('<div class="page-header-desc">Zero-trust multicloud architecture, cryptographic pipeline, and security module interfaces.</div>', unsafe_allow_html=True)

    col_ar1, col_ar2 = st.columns(2, gap="medium")
    with col_ar1:
        with st.container(border=True):
            st.markdown("**Core Framework Modules**")
            st.markdown(
                """
                - **`securecare_core.auth`**: PBKDF2-HMAC-SHA256 password hashing (100,000 iterations) and RFC 6238 TOTP validation.
                - **`securecare_core.rbac`**: Deny-by-default Zero Trust AccessController evaluating role capabilities and ABAC ownership.
                - **`securecare_core.crypto`**: AES-256-GCM envelope encryption (256-bit ephemeral DEK wrapped with Master KEK) and HIPAA Safe Harbor de-identification.
                - **`securecare_core.records`**: Clinical record creation, multicloud replication, and authorized decryption.
                - **`securecare_core.consent`**: Patient consent directives and out-of-band access request lifecycle.
                """
            )
    with col_ar2:
        with st.container(border=True):
            st.markdown("**Monitoring and Auditing**")
            st.markdown(
                """
                - **`securecare_core.anomaly_detector`**: Scikit-Learn Isolation Forest scoring access anomalies (0-100) with explainable factors.
                - **`securecare_core.audit`**: Blockchain-inspired SHA-256 hash-linked audit ledger with bitwise tamper verification.
                - **`securecare_core.cloud_storage`**: Multicloud abstraction (AWS S3, Azure Blob, GCP) with zero-downtime failover.
                - **`securecare_core.compliance`**: Continuous monitoring mapping operational controls to HIPAA §164.312 and GDPR.
                """
            )

    st.markdown("<div style='height: 14px;'></div>", unsafe_allow_html=True)
    with st.container(border=True):
        st.markdown("**Cryptographic Authorization Pipeline**")
        st.markdown(
            """
            ```mermaid
            sequenceDiagram
                autonumber
                actor Clinician as Provider (Dr. Alice Smith)
                participant UI as Portal Interface
                participant Core as SecureCare Core (RBAC / Auth)
                participant Crypto as CryptoManager (AES-256-GCM)
                participant Cloud as Multicloud Adapters (AWS/Azure/GCP)
                participant Ledger as SHA-256 Audit Ledger

                Clinician->>UI: Submit credentials and TOTP
                UI->>Core: Authenticate principal
                Core-->>UI: Session established (Provider)
                Clinician->>UI: Request patient record
                UI->>Core: Enforce policy (check consent / ownership)
                alt Access authorized
                    Core->>Cloud: Fetch encrypted package (failover if offline)
                    Cloud-->>Crypto: Ciphertext and wrapped DEK
                    Crypto->>Crypto: Decrypt DEK, verify tag, decrypt payload
                    Crypto-->>Core: Verified record
                    Core->>Ledger: Append audit block (Outcome: SUCCESS)
                    Core-->>UI: Display record
                else Access denied
                    Core->>Ledger: Append audit block (Outcome: DENIED)
                    Core-->>UI: AccessControlError
                end
            ```
            """
        )
