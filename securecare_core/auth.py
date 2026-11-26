"""SecureCare Authentication & Identity Management Module.
Provides salted PBKDF2-HMAC-SHA256 password hashing, PyOTP TOTP Multi-Factor Authentication (MFA),
and user lifecycle operations.
"""

from __future__ import annotations
import hashlib
import os
import secrets
from typing import Any, Dict, Optional, Tuple
import pyotp
from securecare_core.config import MFA_ISSUER
from securecare_core.database import get_db_connection


class AuthManager:
    """Manages user authentication, password security, and TOTP MFA."""

    ITERATIONS = 100_000

    @staticmethod
    def hash_password(password: str, salt: Optional[str] = None) -> Tuple[str, str]:
        """Hash password using PBKDF2-HMAC-SHA256 with 100,000 iterations and salt."""
        if salt is None:
            salt_bytes = os.urandom(16)
            salt = salt_bytes.hex()
        else:
            salt_bytes = bytes.fromhex(salt)

        key = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt_bytes,
            AuthManager.ITERATIONS,
            dklen=32,
        )
        return key.hex(), salt

    @staticmethod
    def verify_password(password: str, stored_hash: str, salt: str) -> bool:
        """Verify password against stored salt and PBKDF2 hash using constant-time comparison."""
        computed_hash, _ = AuthManager.hash_password(password, salt)
        return secrets.compare_digest(computed_hash, stored_hash)

    @staticmethod
    def generate_totp_secret() -> str:
        """Generate a random Base32 TOTP secret key for PyOTP."""
        return pyotp.random_base32()

    @staticmethod
    def get_totp_uri(username: str, secret: str) -> str:
        """Generate standard otpauth:// URI for QR code integration."""
        totp = pyotp.TOTP(secret)
        return totp.provisioning_uri(name=username, issuer_name=MFA_ISSUER)

    @staticmethod
    def get_current_totp(secret: str) -> str:
        """Helper to get current 6-digit TOTP code (for demo & automated testing)."""
        totp = pyotp.TOTP(secret)
        return totp.now()

    @staticmethod
    def verify_totp(secret: str, code: str) -> bool:
        """Verify user-provided 6-digit TOTP code with time drift window of +-1 (30s)."""
        if not code or not secret:
            return False
        totp = pyotp.TOTP(secret)
        return totp.verify(code.strip(), valid_window=1)

    @staticmethod
    def create_user(
        username: str,
        password: str,
        role: str,
        full_name: str,
        email: str,
        totp_secret: Optional[str] = None,
        db_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Create a new user account with hashed credentials and TOTP secret."""
        pwd_hash, salt = AuthManager.hash_password(password)
        secret = totp_secret or AuthManager.generate_totp_secret()

        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO users (username, password_hash, salt, role, full_name, email, totp_secret, mfa_enabled, is_active)
            VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1)
            """,
            (username.strip(), pwd_hash, salt, role, full_name.strip(), email.strip(), secret),
        )
        conn.commit()
        user_id = cur.lastrowid
        conn.close()

        return {
            "id": user_id,
            "username": username,
            "role": role,
            "full_name": full_name,
            "email": email,
            "totp_secret": secret,
        }

    @staticmethod
    def get_user_by_username(username: str, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Fetch user record by username."""
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE username = ? AND is_active = 1", (username.strip(),))
        row = cur.fetchone()
        conn.close()
        return dict(row) if row else None

    @staticmethod
    def authenticate_credentials(
        username: str, password: str, db_path: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """Verify primary password. Returns user dict on success, None on failure."""
        user = AuthManager.get_user_by_username(username, db_path)
        if not user:
            return None

        if AuthManager.verify_password(password, user["password_hash"], user["salt"]):
            return user
        return None

    @staticmethod
    def authenticate_full(
        username: str, password: str, totp_code: str, db_path: Optional[str] = None
    ) -> Tuple[bool, Optional[Dict[str, Any]], str]:
        """Full 2FA Authentication pipeline: Password check + TOTP token validation."""
        user = AuthManager.authenticate_credentials(username, password, db_path)
        if not user:
            return False, None, "Invalid username or password."

        if user.get("mfa_enabled", 1):
            if not AuthManager.verify_totp(user["totp_secret"], totp_code):
                return False, None, "Invalid or expired Multi-Factor Authentication (MFA) TOTP code."

        return True, user, "Authentication successful."


auth_mgr = AuthManager()
