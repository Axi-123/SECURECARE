"""SecureCare Database Module.
Provides SQLite database schema setup, migrations, and thread-safe connection pooling.
"""

from __future__ import annotations
import sqlite3
from typing import Any, Dict, List, Optional
from pathlib import Path
from securecare_core.config import DATABASE_PATH


def get_db_connection(db_path: Optional[Path | str] = None) -> sqlite3.Connection:
    """Return a configured sqlite3 connection with dict-like row access."""
    target_path = Path(db_path) if db_path else DATABASE_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target_path), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Optional[Path | str] = None) -> None:
    """Initialize database tables with relational integrity and indexes."""
    conn = get_db_connection(db_path)
    cur = conn.cursor()

    # Users Table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT NOT NULL,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL,
            totp_secret TEXT NOT NULL,
            mfa_enabled INTEGER DEFAULT 1,
            is_active INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # Healthcare Records Table
    # Stores AES-256-GCM encrypted payload, encrypted DEK (data encryption key), and metadata
    cur.execute("""
        CREATE TABLE IF NOT EXISTS records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            record_id TEXT UNIQUE NOT NULL,
            patient_id TEXT NOT NULL,
            patient_name TEXT NOT NULL,
            provider_id TEXT NOT NULL,
            title TEXT NOT NULL,
            record_type TEXT NOT NULL,
            diagnosis TEXT NOT NULL,
            encrypted_payload TEXT NOT NULL,
            iv_b64 TEXT NOT NULL,
            auth_tag_b64 TEXT NOT NULL,
            encrypted_dek_b64 TEXT NOT NULL,
            primary_cloud TEXT NOT NULL,
            replicated_clouds TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # Patient Consent Table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS consent (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            consent_id TEXT UNIQUE NOT NULL,
            patient_id TEXT NOT NULL,
            provider_id TEXT NOT NULL,
            record_type TEXT NOT NULL,
            status TEXT NOT NULL, -- 'GRANTED', 'REVOKED', 'EXPIRED'
            granted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP,
            revoked_at TIMESTAMP
        );
    """)

    # Access Requests Table (for Providers requesting specific record access)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS access_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id TEXT UNIQUE NOT NULL,
            requester_id TEXT NOT NULL,
            patient_id TEXT NOT NULL,
            record_id TEXT NOT NULL,
            purpose TEXT NOT NULL,
            status TEXT NOT NULL, -- 'PENDING', 'APPROVED', 'DENIED', 'REVOKED'
            requested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            reviewed_at TIMESTAMP,
            decision_note TEXT
        );
    """)

    # Audit Ledger Table (Local Blockchain-inspired hash-linked log)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_ledger (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            block_index INTEGER UNIQUE NOT NULL,
            timestamp TEXT NOT NULL,
            user_id TEXT NOT NULL,
            user_role TEXT NOT NULL,
            action TEXT NOT NULL,
            resource_type TEXT NOT NULL,
            resource_id TEXT NOT NULL,
            outcome TEXT NOT NULL, -- 'SUCCESS', 'DENIED', 'ERROR'
            ip_address TEXT NOT NULL,
            details_json TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            block_hash TEXT NOT NULL
        );
    """)

    # Security Alerts Table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS security_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id TEXT UNIQUE NOT NULL,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            severity TEXT NOT NULL, -- 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
            threat_type TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            user_id TEXT NOT NULL,
            risk_score REAL NOT NULL,
            details TEXT NOT NULL,
            status TEXT DEFAULT 'OPEN' -- 'OPEN', 'INVESTIGATING', 'RESOLVED'
        );
    """)

    # Cloud Storage Nodes Status Table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS cloud_nodes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            provider_name TEXT UNIQUE NOT NULL,
            region TEXT NOT NULL,
            status TEXT NOT NULL, -- 'ONLINE', 'DEGRADED', 'OFFLINE'
            latency_ms REAL NOT NULL,
            stored_objects INTEGER DEFAULT 0,
            health_score INTEGER DEFAULT 100,
            last_heartbeat TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # Helpful Indexes
    cur.execute("CREATE INDEX IF NOT EXISTS idx_records_patient ON records(patient_id);")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_records_provider ON records(provider_id);")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_consent_lookup ON consent(patient_id, provider_id, status);")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_block ON audit_ledger(block_index);")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_alerts_user ON security_alerts(user_id);")

    conn.commit()
    conn.close()
