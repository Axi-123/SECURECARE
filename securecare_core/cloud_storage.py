"""SecureCare Multicloud Storage & Failover Module.
Simulates AWS S3, Azure Blob Storage, and Google Cloud Storage (GCP) endpoints with
geo-replication, simulated latency, outage injection, and automatic zero-downtime failover.
"""

from __future__ import annotations
import json
import time
from typing import Any, Dict, List, Optional, Tuple
from pathlib import Path
from securecare_core.config import (
    CLOUD_STORAGE_DIR,
    CLOUD_AWS,
    CLOUD_AZURE,
    CLOUD_GCP,
    ALL_CLOUDS,
)
from securecare_core.database import get_db_connection


class CloudStorageAdapter:
    """Manages multicloud object storage, replication, and disaster recovery failover."""

    def __init__(self, storage_root: Path = CLOUD_STORAGE_DIR):
        self.storage_root = storage_root
        self.cloud_dirs = {
            CLOUD_AWS: self.storage_root / "aws",
            CLOUD_AZURE: self.storage_root / "azure",
            CLOUD_GCP: self.storage_root / "gcp",
        }
        for path in self.cloud_dirs.values():
            path.mkdir(parents=True, exist_ok=True)

    def init_cloud_nodes(self, db_path: Optional[str] = None) -> None:
        """Seed cloud node telemetry table if not already populated."""
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        nodes = [
            (CLOUD_AWS, "us-east-1 (N. Virginia)", "ONLINE", 24.5, 99),
            (CLOUD_AZURE, "eastus (Virginia)", "ONLINE", 28.2, 98),
            (CLOUD_GCP, "us-central1 (Iowa)", "ONLINE", 22.8, 100),
        ]
        for name, region, status, latency, health in nodes:
            cur.execute(
                """
                INSERT OR IGNORE INTO cloud_nodes (provider_name, region, status, latency_ms, health_score)
                VALUES (?, ?, ?, ?, ?)
                """,
                (name, region, status, latency, health),
            )
        conn.commit()
        conn.close()

    def get_nodes_status(self, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
        """Fetch real-time status, health, and latency for all cloud providers."""
        self.init_cloud_nodes(db_path)
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute("SELECT * FROM cloud_nodes ORDER BY provider_name ASC")
        rows = cur.fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def set_node_status(
        self, provider_name: str, new_status: str, db_path: Optional[str] = None
    ) -> bool:
        """Simulate cloud outage or recovery (ONLINE, DEGRADED, OFFLINE)."""
        latency = 25.0
        health = 100
        if new_status == "DEGRADED":
            latency = 185.0
            health = 60
        elif new_status == "OFFLINE":
            latency = 999.0
            health = 0

        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute(
            """
            UPDATE cloud_nodes 
            SET status = ?, latency_ms = ?, health_score = ?, last_heartbeat = CURRENT_TIMESTAMP
            WHERE provider_name = ?
            """,
            (new_status, latency, health, provider_name),
        )
        conn.commit()
        affected = cur.rowcount
        conn.close()
        return affected > 0

    def store_multicloud(
        self,
        record_id: str,
        encrypted_package: Dict[str, Any],
        primary_cloud: str = CLOUD_AWS,
        db_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Store encrypted payload in primary cloud and replicate asynchronously to secondary clouds."""
        data_json = json.dumps(encrypted_package, indent=2)
        replicated_to = []

        # 1. Write to local simulated folders for all providers
        for cloud_name, folder in self.cloud_dirs.items():
            file_path = folder / f"{record_id}.enc.json"
            file_path.write_text(data_json, encoding="utf-8")
            if cloud_name != primary_cloud:
                replicated_to.append(cloud_name)

        # 2. Update object counters in DB
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute("UPDATE cloud_nodes SET stored_objects = stored_objects + 1")
        conn.commit()
        conn.close()

        return {
            "record_id": record_id,
            "primary": primary_cloud,
            "replicated_to": replicated_to,
            "redundancy_factor": len(ALL_CLOUDS),
        }

    def retrieve_with_failover(
        self,
        record_id: str,
        primary_cloud: str = CLOUD_AWS,
        db_path: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], str, bool]:
        """Retrieve record with automatic failover if primary cloud is OFFLINE.
        
        Returns: (encrypted_package, serving_cloud, failed_over_bool)
        """
        nodes = {n["provider_name"]: n for n in self.get_nodes_status(db_path)}
        primary_node = nodes.get(primary_cloud, {"status": "ONLINE"})

        # Check if primary is healthy
        if primary_node["status"] in ("ONLINE", "DEGRADED"):
            file_path = self.cloud_dirs[primary_cloud] / f"{record_id}.enc.json"
            if file_path.exists():
                package = json.loads(file_path.read_text(encoding="utf-8"))
                return package, primary_cloud, False

        # Failover to first available healthy replica
        for cloud_name in ALL_CLOUDS:
            if cloud_name == primary_cloud:
                continue
            replica_node = nodes.get(cloud_name, {"status": "ONLINE"})
            if replica_node["status"] in ("ONLINE", "DEGRADED"):
                file_path = self.cloud_dirs[cloud_name] / f"{record_id}.enc.json"
                if file_path.exists():
                    package = json.loads(file_path.read_text(encoding="utf-8"))
                    return package, cloud_name, True

        raise RuntimeError(
            f"Multicloud Disaster Alert: All cloud storage nodes are OFFLINE for record {record_id}!"
        )


cloud_adapter = CloudStorageAdapter()
