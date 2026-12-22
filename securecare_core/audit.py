"""SecureCare Audit Ledger & Chain Integrity Module.
Provides an immutable, tamper-evident hash-linked blockchain-inspired ledger for all
security and access events, with cryptographic integrity verification and tamper detection.
"""

from __future__ import annotations
import datetime
import hashlib
import json
import tempfile
from contextlib import closing
import sqlite3
from typing import Any, Dict, List, Optional, Tuple
from pathlib import Path
from securecare_core.database import get_db_connection


class AuditLedger:
    """Blockchain-inspired hash-linked audit ledger."""

    GENESIS_PREV_HASH = "0000000000000000000000000000000000000000000000000000000000000000"

    @classmethod
    def compute_block_hash(
        cls,
        block_index: int,
        timestamp: str,
        user_id: str,
        user_role: str,
        action: str,
        resource_type: str,
        resource_id: str,
        outcome: str,
        details_json: str,
        prev_hash: str,
    ) -> str:
        """Compute cryptographic SHA-256 hash across block components."""
        serialized = (
            f"{block_index}|{timestamp}|{user_id}|{user_role}|{action}|"
            f"{resource_type}|{resource_id}|{outcome}|{details_json}|{prev_hash}"
        )
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    @classmethod
    def log_event(
        cls,
        user_id: str,
        user_role: str,
        action: str,
        resource_type: str,
        resource_id: str,
        outcome: str,
        details: Optional[Dict[str, Any]] = None,
        ip_address: str = "127.0.0.1",
        db_path: Optional[str | Path] = None,
        connection: Optional[sqlite3.Connection] = None,
    ) -> Dict[str, Any]:
        """Append an immutable hash-linked entry to the audit ledger."""
        conn = connection if connection is not None else get_db_connection(db_path)
        cur = conn.cursor()

        if connection is None:
            cur.execute("BEGIN IMMEDIATE")
        # Get latest block to link previous hash
        cur.execute("SELECT block_index, block_hash FROM audit_ledger ORDER BY block_index DESC LIMIT 1")
        last_block = cur.fetchone()

        if last_block is None:
            block_index = 0
            prev_hash = cls.GENESIS_PREV_HASH
        else:
            block_index = last_block["block_index"] + 1
            prev_hash = last_block["block_hash"]

        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
        details_str = json.dumps(details or {}, sort_keys=True)

        block_hash = cls.compute_block_hash(
            block_index=block_index,
            timestamp=timestamp,
            user_id=user_id,
            user_role=user_role,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            details_json=details_str,
            prev_hash=prev_hash,
        )

        cur.execute(
            """
            INSERT INTO audit_ledger (
                block_index, timestamp, user_id, user_role, action, resource_type,
                resource_id, outcome, ip_address, details_json, prev_hash, block_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                block_index,
                timestamp,
                user_id,
                user_role,
                action,
                resource_type,
                resource_id,
                outcome,
                ip_address,
                details_str,
                prev_hash,
                block_hash,
            ),
        )
        if connection is None:
            conn.commit()
            conn.close()

        return {
            "block_index": block_index,
            "timestamp": timestamp,
            "action": action,
            "outcome": outcome,
            "block_hash": block_hash,
            "prev_hash": prev_hash,
        }

    @classmethod
    def get_ledger(
        cls, limit: int = 100, db_path: Optional[str | Path] = None
    ) -> List[Dict[str, Any]]:
        """Retrieve audit ledger records in reverse chronological order."""
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute(
            "SELECT * FROM audit_ledger ORDER BY block_index DESC LIMIT ?",
            (limit,),
        )
        rows = cur.fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @classmethod
    def verify_integrity(
        cls, db_path: Optional[str | Path] = None
    ) -> Tuple[bool, int, Optional[str]]:
        """Verify the cryptographic hash-link chain across all blocks in the ledger.
        
        Returns: (is_valid: bool, verified_count: int, error_message: Optional[str])
        """
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute("SELECT * FROM audit_ledger ORDER BY block_index ASC")
        blocks = cur.fetchall()
        conn.close()

        if not blocks:
            return True, 0, "Ledger is empty (no blocks to verify)."

        expected_prev_hash = cls.GENESIS_PREV_HASH

        for block in blocks:
            idx = block["block_index"]
            stored_prev = block["prev_hash"]
            stored_hash = block["block_hash"]

            # 1. Verify link to previous block
            if stored_prev != expected_prev_hash:
                return (
                    False,
                    idx,
                    f"Integrity Violation at Block #{idx}: Previous hash '{stored_prev[:12]}...' does not match expected '{expected_prev_hash[:12]}...'.",
                )

            # 2. Re-compute hash from block contents
            recalculated_hash = cls.compute_block_hash(
                block_index=idx,
                timestamp=block["timestamp"],
                user_id=block["user_id"],
                user_role=block["user_role"],
                action=block["action"],
                resource_type=block["resource_type"],
                resource_id=block["resource_id"],
                outcome=block["outcome"],
                details_json=block["details_json"],
                prev_hash=stored_prev,
            )

            if recalculated_hash != stored_hash:
                return (
                    False,
                    idx,
                    f"Tamper Detected at Block #{idx}: Block hash '{stored_hash[:12]}...' does not match recomputed '{recalculated_hash[:12]}...'. Payload has been altered!",
                )

            expected_prev_hash = stored_hash

        return True, len(blocks), f"Audit chain verified successfully ({len(blocks)} blocks cryptographically intact)."

    @classmethod
    def simulate_tampering_on_disposable_copy(
        cls, target_block_index: int = 2
    ) -> Dict[str, Any]:
        """Create a disposable copy of the database, tamper with one block, and run verification.
        
        Demonstrates tamper detection without destroying the main database.
        """
        with tempfile.TemporaryDirectory() as directory:
            disposable_path = Path(directory) / "audit.db"
            with closing(get_db_connection()) as source, closing(sqlite3.connect(disposable_path)) as copy:
                source.backup(copy)
                affected = copy.execute(
                    "UPDATE audit_ledger SET details_json = ? WHERE block_index = ?",
                    ('{"simulated_change":true}', target_block_index),
                ).rowcount
                copy.commit()
            if not affected:
                return {"success": False, "error": "Block not found."}
            is_valid, fail_index, reason = cls.verify_integrity(db_path=disposable_path)

        return {
            "success": True,
            "tampered_block_index": target_block_index,
            "detected_by_chain": not is_valid,
            "chain_valid": is_valid,
            "detection_message": reason,
        }


audit_ledger = AuditLedger()
