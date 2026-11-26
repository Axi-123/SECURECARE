"""SecureCare Cryptography & Anonymization Module.
Implements AES-256-GCM envelope encryption (Master Key + DEK), cryptographic integrity checks,
and HIPAA Safe Harbor de-identification for research use.
"""

from __future__ import annotations
import base64
import hashlib
import json
import os
import re
from typing import Any, Dict, Tuple
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from securecare_core.config import MASTER_KEY


class CryptoManager:
    """Manages envelope encryption with AES-256-GCM and research de-identification."""

    def __init__(self, master_key: bytes = MASTER_KEY):
        self.master_key = master_key
        self.master_aesgcm = AESGCM(self.master_key)

    def generate_dek(self) -> bytes:
        """Generate a cryptographically secure 256-bit ephemeral Data Encryption Key (DEK)."""
        return AESGCM.generate_key(bit_length=256)

    def encrypt_envelope(self, plaintext_dict_or_str: Any) -> Dict[str, str]:
        """Encrypt payload using AES-256-GCM envelope encryption.
        
        Returns dictionary containing:
        - encrypted_payload: base64 ciphertext
        - iv_b64: base64 12-byte nonce
        - auth_tag_b64: base64 16-byte authentication tag
        - encrypted_dek_b64: base64 DEK encrypted with Master KEK
        """
        if isinstance(plaintext_dict_or_str, (dict, list)):
            data_bytes = json.dumps(plaintext_dict_or_str, default=str).encode("utf-8")
        elif isinstance(plaintext_dict_or_str, str):
            data_bytes = plaintext_dict_or_str.encode("utf-8")
        else:
            data_bytes = str(plaintext_dict_or_str).encode("utf-8")

        # 1. Ephemeral DEK
        dek = self.generate_dek()
        data_cipher = AESGCM(dek)

        # 2. Encrypt Data with DEK
        data_nonce = os.urandom(12)
        # AESGCM.encrypt returns ciphertext + 16-byte tag appended at the end
        full_ciphertext = data_cipher.encrypt(data_nonce, data_bytes, None)
        ciphertext = full_ciphertext[:-16]
        auth_tag = full_ciphertext[-16:]

        # 3. Encrypt DEK with Master KEK
        kek_nonce = os.urandom(12)
        encrypted_dek_raw = self.master_aesgcm.encrypt(kek_nonce, dek, None)
        # Package DEK nonce + encrypted DEK together
        packaged_dek = kek_nonce + encrypted_dek_raw

        return {
            "encrypted_payload": base64.b64encode(ciphertext).decode("utf-8"),
            "iv_b64": base64.b64encode(data_nonce).decode("utf-8"),
            "auth_tag_b64": base64.b64encode(auth_tag).decode("utf-8"),
            "encrypted_dek_b64": base64.b64encode(packaged_dek).decode("utf-8"),
        }

    def decrypt_envelope(
        self,
        encrypted_payload_b64: str,
        iv_b64: str,
        auth_tag_b64: str,
        encrypted_dek_b64: str,
    ) -> Dict[str, Any] | str:
        """Decrypt AES-256-GCM envelope ciphertext and verify integrity tag."""
        ciphertext = base64.b64decode(encrypted_payload_b64.encode("utf-8"))
        data_nonce = base64.b64decode(iv_b64.encode("utf-8"))
        auth_tag = base64.b64decode(auth_tag_b64.encode("utf-8"))
        packaged_dek = base64.b64decode(encrypted_dek_b64.encode("utf-8"))

        # 1. Decrypt DEK with Master KEK
        kek_nonce = packaged_dek[:12]
        encrypted_dek = packaged_dek[12:]
        dek = self.master_aesgcm.decrypt(kek_nonce, encrypted_dek, None)

        # 2. Decrypt Data with DEK
        data_cipher = AESGCM(dek)
        full_ciphertext = ciphertext + auth_tag
        decrypted_bytes = data_cipher.decrypt(data_nonce, full_ciphertext, None)
        decrypted_str = decrypted_bytes.decode("utf-8")

        try:
            return json.loads(decrypted_str)
        except json.JSONDecodeError:
            return decrypted_str

    @staticmethod
    def sha256_hash(data: str | bytes) -> str:
        """Compute SHA-256 hex digest for cryptographic hashing and audit blocks."""
        if isinstance(data, str):
            data = data.encode("utf-8")
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def anonymize_for_research(record_dict: Dict[str, Any]) -> Dict[str, Any]:
        """Apply HIPAA Safe Harbor de-identification to strip direct identifiers.
        
        Removes:
        - Patient direct names and contacts
        - Exact dates of birth (converts to age band)
        - Medical record numbers / SSNs
        - Geographic units smaller than state
        """
        anon_record = record_dict.copy()

        # Pseudonymize patient identifier with deterministic salted hash
        patient_id = str(anon_record.get("patient_id", "ANON"))
        pseudo_id = "ANON-SUBJ-" + hashlib.sha256(f"SALT_{patient_id}".encode()).hexdigest()[:8].upper()
        anon_record["subject_pseudonym"] = pseudo_id

        # Redact direct identifiers
        anon_record.pop("patient_name", None)
        anon_record.pop("patient_id", None)
        anon_record.pop("email", None)
        anon_record.pop("phone", None)
        anon_record.pop("ssn", None)
        anon_record.pop("mrn", None)
        anon_record.pop("address", None)

        # Mask dates: preserve only year or convert to relative encounter
        created_at = anon_record.get("created_at", "")
        if created_at and len(created_at) >= 4:
            anon_record["encounter_year"] = created_at[:4]
            anon_record.pop("created_at", None)
            anon_record.pop("updated_at", None)

        # Generalize age if present
        payload = anon_record.get("clinical_data", {})
        if isinstance(payload, dict):
            clean_payload = payload.copy()
            clean_payload.pop("patient_ssn", None)
            clean_payload.pop("patient_name", None)
            clean_payload.pop("dob", None)
            clean_payload.pop("contact", None)

            age = clean_payload.get("age")
            if age is not None:
                try:
                    age_val = int(age)
                    if age_val >= 90:
                        clean_payload["age_group"] = "90+"
                    else:
                        decade = (age_val // 10) * 10
                        clean_payload["age_group"] = f"{decade}-{decade+9}"
                    clean_payload.pop("age", None)
                except Exception:
                    clean_payload["age_group"] = "Unknown"

            anon_record["clinical_data"] = clean_payload

        # Ensure no encryption artifacts leak to research export
        anon_record.pop("iv_b64", None)
        anon_record.pop("auth_tag_b64", None)
        anon_record.pop("encrypted_dek_b64", None)
        anon_record.pop("encrypted_payload", None)

        return anon_record


crypto_mgr = CryptoManager()
