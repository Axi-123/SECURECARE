"""SecureCare AI-Driven Anomaly Detection & Threat Intelligence Module.
Trains an Isolation Forest model to detect malicious behaviors (credential stuffing,
bulk data exfiltration, off-hours access) with transparent, explainable risk scoring.
"""

from __future__ import annotations
import datetime
import uuid
from typing import Any, Dict, List, Optional, Tuple
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from securecare_core.config import MODEL_PATH
from securecare_core.database import get_db_connection
from securecare_core.audit import audit_ledger


class AnomalyDetector:
    """Scikit-Learn Isolation Forest anomaly detector with explainable risk attribution."""

    FEATURE_NAMES = [
        "hour_of_day",
        "request_rate_per_min",
        "failed_logins_last_hour",
        "records_accessed_count",
        "data_download_size_kb",
        "ip_risk_score",
        "off_hours_flag",
    ]

    def __init__(self):
        self.model: Optional[IsolationForest] = None
        self._is_trained = False
        self.train_baseline_model()

    def generate_synthetic_baseline(self, n_samples: int = 1200) -> np.ndarray:
        """Generate representative normal healthcare access telemetry."""
        np.random.seed(42)

        # Normal business hours access: primarily 8 AM - 6 PM
        hours = np.random.normal(loc=13.0, scale=3.0, size=n_samples).clip(7, 19).astype(int)
        # Low request rate: 1 - 12 req/min
        request_rate = np.random.uniform(1.0, 12.0, size=n_samples)
        # Rare failed logins: 0 to 1
        failed_logins = np.random.choice([0, 1], size=n_samples, p=[0.92, 0.08])
        # Normal records accessed per session: 1 to 6
        records_accessed = np.random.poisson(lam=2.5, size=n_samples).clip(1, 8)
        # Normal record sizes: 10 - 60 KB
        download_kb = np.random.normal(loc=35.0, scale=12.0, size=n_samples).clip(5, 90)
        # Clean local or enterprise IP risk score: 0 - 15
        ip_risk = np.random.uniform(0.0, 15.0, size=n_samples)
        # Off-hours flag: 0
        off_hours = np.zeros(n_samples)

        # Inject 3% slight noise
        noise_idx = np.random.choice(n_samples, size=int(n_samples * 0.03), replace=False)
        hours[noise_idx] = np.random.choice([22, 23, 1, 2], size=len(noise_idx))
        off_hours[noise_idx] = 1.0

        return np.column_stack([
            hours,
            request_rate,
            failed_logins,
            records_accessed,
            download_kb,
            ip_risk,
            off_hours,
        ])

    def train_baseline_model(self) -> None:
        """Train Isolation Forest on synthetic benign access telemetry."""
        X_train = self.generate_synthetic_baseline(n_samples=1500)
        self.model = IsolationForest(
            n_estimators=100,
            contamination=0.05,
            random_state=42,
        )
        self.model.fit(X_train)
        self._is_trained = True

    def evaluate_telemetry(self, features: Dict[str, float]) -> Dict[str, Any]:
        """Evaluate access event telemetry.
        
        Returns:
        - is_anomaly (bool)
        - risk_score (0 - 100)
        - severity ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')
        - risk_factors (List[str] explainability reasons)
        """
        if not self._is_trained or self.model is None:
            self.train_baseline_model()

        feature_vector = np.array([
            features.get("hour_of_day", 14),
            features.get("request_rate_per_min", 5.0),
            features.get("failed_logins_last_hour", 0),
            features.get("records_accessed_count", 1),
            features.get("data_download_size_kb", 25.0),
            features.get("ip_risk_score", 5.0),
            features.get("off_hours_flag", 0),
        ]).reshape(1, -1)

        raw_pred = self.model.predict(feature_vector)[0]  # -1 anomaly, 1 normal
        raw_score = self.model.decision_function(feature_vector)[0]  # lower = more anomalous

        # Scale raw decision score (-0.35 to 0.25) to intuitive 0 - 100 risk score
        # Normal score > 0 yields risk < 40; negative score yields risk > 60
        normalized_risk = float(np.clip(50.0 - (raw_score * 125.0), 0.0, 100.0))

        # Explainability: Determine which features contributed to elevated risk
        risk_factors = []
        if features.get("failed_logins_last_hour", 0) >= 3:
            risk_factors.append(f"Excessive failed logins ({features['failed_logins_last_hour']} attempts/hr)")
            normalized_risk = max(normalized_risk, 75.0)

        if features.get("data_download_size_kb", 0) >= 200:
            risk_factors.append(f"Abnormal bulk payload download ({features['data_download_size_kb']} KB)")
            normalized_risk = max(normalized_risk, 80.0)

        if features.get("records_accessed_count", 0) >= 15:
            risk_factors.append(f"High-frequency patient record enumeration ({features['records_accessed_count']} records)")
            normalized_risk = max(normalized_risk, 82.0)

        if features.get("request_rate_per_min", 0) >= 35:
            risk_factors.append(f"Automated traffic burst ({features['request_rate_per_min']} req/min)")
            normalized_risk = max(normalized_risk, 70.0)

        if features.get("off_hours_flag", 0) == 1:
            risk_factors.append(f"Off-hours access anomaly (Hour {int(features.get('hour_of_day', 0))}:00 UTC)")
            normalized_risk = max(normalized_risk, 60.0)

        if features.get("ip_risk_score", 0) >= 60:
            risk_factors.append(f"High-threat IP origin reputation (Reputation Score {features['ip_risk_score']})")
            normalized_risk = max(normalized_risk, 85.0)

        is_anomaly = bool(raw_pred == -1 or normalized_risk >= 65.0)

        if normalized_risk >= 85:
            severity = "CRITICAL"
        elif normalized_risk >= 70:
            severity = "HIGH"
        elif normalized_risk >= 45:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        if not risk_factors:
            risk_factors.append("Nominal behavioral baseline patterns observed.")

        return {
            "is_anomaly": is_anomaly,
            "risk_score": round(normalized_risk, 1),
            "severity": severity,
            "decision_function": round(float(raw_score), 4),
            "risk_factors": risk_factors,
        }

    def record_security_alert(
        self,
        severity: str,
        threat_type: str,
        source_ip: str,
        user_id: str,
        risk_score: float,
        details: str,
        db_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Persist a security threat alert into database."""
        alert_id = f"ALT-{uuid.uuid4().hex[:8].upper()}"
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO security_alerts (
                alert_id, severity, threat_type, source_ip, user_id, risk_score, details, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN')
            """,
            (alert_id, severity, threat_type, source_ip, user_id, risk_score, details),
        )
        conn.commit()
        conn.close()

        # Also log to immutable audit ledger
        audit_ledger.log_event(
            user_id="SYSTEM_AI_SENTINEL",
            user_role="SecurityEngine",
            action="SECURITY_THREAT_DETECTED",
            resource_type="SECURITY_ALERT",
            resource_id=alert_id,
            outcome="DETECTED",
            details={
                "threat_type": threat_type,
                "severity": severity,
                "risk_score": risk_score,
                "targeted_user": user_id,
            },
            ip_address=source_ip,
            db_path=db_path,
        )

        return {
            "alert_id": alert_id,
            "severity": severity,
            "threat_type": threat_type,
            "risk_score": risk_score,
            "status": "OPEN",
        }

    def simulate_threat(
        self, scenario: str, user_id: str = "unknown_entity", db_path: Optional[str] = None
    ) -> Dict[str, Any]:
        """Interactive Demonstration Scenario Simulator.
        
        Scenarios:
        - 'failed_logins': Brute force credential stuffing
        - 'unusual_access': Late-night anomalous access from foreign IP
        - 'excessive_downloads': Mass data exfiltration attempt
        """
        now = datetime.datetime.now(datetime.timezone.utc)

        if scenario == "failed_logins":
            features = {
                "hour_of_day": now.hour,
                "request_rate_per_min": 48.0,
                "failed_logins_last_hour": 7,
                "records_accessed_count": 0,
                "data_download_size_kb": 2.0,
                "ip_risk_score": 88.0,
                "off_hours_flag": 1 if now.hour in [23, 0, 1, 2, 3, 4] else 0,
            }
            threat_type = "Credential Stuffing / Brute Force Attack"
            ip = "185.220.101.5"

        elif scenario == "excessive_downloads":
            features = {
                "hour_of_day": 2,
                "request_rate_per_min": 65.0,
                "failed_logins_last_hour": 0,
                "records_accessed_count": 42,
                "data_download_size_kb": 1850.0,
                "ip_risk_score": 92.0,
                "off_hours_flag": 1,
            }
            threat_type = "Bulk PHI Data Exfiltration Attempt"
            ip = "194.26.29.112"

        else:  # unusual_access
            features = {
                "hour_of_day": 3,
                "request_rate_per_min": 28.0,
                "failed_logins_last_hour": 2,
                "records_accessed_count": 18,
                "data_download_size_kb": 320.0,
                "ip_risk_score": 74.0,
                "off_hours_flag": 1,
            }
            threat_type = "Unusual Off-Hours Record Harvesting"
            ip = "45.154.255.8"

        eval_res = self.evaluate_telemetry(features)
        details_text = f"{threat_type} triggered via simulated vectors: " + ", ".join(eval_res["risk_factors"])

        alert_record = self.record_security_alert(
            severity=eval_res["severity"],
            threat_type=threat_type,
            source_ip=ip,
            user_id=user_id,
            risk_score=eval_res["risk_score"],
            details=details_text,
            db_path=db_path,
        )

        return {
            "scenario": scenario,
            "threat_type": threat_type,
            "ip": ip,
            "telemetry_features": features,
            "evaluation": eval_res,
            "alert": alert_record,
        }

    @staticmethod
    def get_alerts(limit: int = 50, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
        """Retrieve recent security alerts."""
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute("SELECT * FROM security_alerts ORDER BY id DESC LIMIT ?", (limit,))
        rows = cur.fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def update_alert_status(alert_id: str, new_status: str, db_path: Optional[str] = None) -> bool:
        """Update threat alert resolution status."""
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute("UPDATE security_alerts SET status = ? WHERE alert_id = ?", (new_status, alert_id))
        conn.commit()
        affected = cur.rowcount
        conn.close()
        return affected > 0


anomaly_detector = AnomalyDetector()
