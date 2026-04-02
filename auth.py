"""
CyberShield — auth.py
Handles user registration, login, token management, and password hashing.
Uses hashlib (stdlib) for PBKDF2-HMAC password hashing.
Uses secrets for secure token generation.
"""

import hashlib
import hmac
import os
import secrets
import time
from typing import Optional

from database import DatabaseService

# Token TTL in seconds (24 hours)
TOKEN_TTL = 86400

# In-memory token store: { token: { user_id, expires_at } }
# In production, move this to Redis or the database.
_active_tokens: dict = {}


class AuthService:

    # ── Password Hashing ──────────────────────────────────────

    @staticmethod
    def hash_password(password: str) -> str:
        """
        Hash a password using PBKDF2-HMAC-SHA256 with a random salt.
        Returns "salt$hash" as a hex string.
        """
        salt = secrets.token_hex(16)
        dk = hashlib.pbkdf2_hmac(
            hash_name="sha256",
            password=password.encode("utf-8"),
            salt=salt.encode("utf-8"),
            iterations=260_000
        )
        return f"{salt}${dk.hex()}"

    @staticmethod
    def verify_password(password: str, stored_hash: str) -> bool:
        """Verify a password against a stored hash."""
        try:
            salt, hash_hex = stored_hash.split("$", 1)
            dk = hashlib.pbkdf2_hmac(
                hash_name="sha256",
                password=password.encode("utf-8"),
                salt=salt.encode("utf-8"),
                iterations=260_000
            )
            expected = bytes.fromhex(hash_hex)
            return hmac.compare_digest(dk, expected)
        except Exception:
            return False

    # ── Token Management ──────────────────────────────────────

    @staticmethod
    def generate_token() -> str:
        return secrets.token_urlsafe(48)

    @staticmethod
    def store_token(token: str, user_id: int):
        _active_tokens[token] = {
            "user_id": user_id,
            "expires_at": time.time() + TOKEN_TTL
        }

    @staticmethod
    def validate_token(token: str) -> Optional[dict]:
        """Return user dict if token is valid, else None."""
        entry = _active_tokens.get(token)
        if not entry:
            return None
        if time.time() > entry["expires_at"]:
            del _active_tokens[token]
            return None
        user = DatabaseService.get_user_by_id(entry["user_id"])
        if user:
            user["token"] = token
        return user

    @staticmethod
    def revoke_token(token: str):
        _active_tokens.pop(token, None)

    # ── Register ──────────────────────────────────────────────

    @staticmethod
    def register(first_name: str, last_name: str, company: str,
                 email: str, password: str) -> dict:
        """Register a new user. Returns {success, user/error}."""
        # Check email already exists
        existing = DatabaseService.get_user_by_email(email)
        if existing:
            return {"success": False, "error": "An account with this email already exists."}

        if len(password) < 8:
            return {"success": False, "error": "Password must be at least 8 characters."}

        password_hash = AuthService.hash_password(password)
        user_id = DatabaseService.create_user(
            first_name=first_name,
            last_name=last_name,
            company=company,
            email=email,
            password_hash=password_hash
        )

        token = AuthService.generate_token()
        AuthService.store_token(token, user_id)

        return {
            "success": True,
            "user": {
                "id": user_id,
                "first_name": first_name,
                "last_name": last_name,
                "company": company,
                "email": email,
                "token": token
            }
        }

    # ── Login ─────────────────────────────────────────────────

    @staticmethod
    def login(email: str, password: str) -> dict:
        """Authenticate user. Returns {success, user/error}."""
        user = DatabaseService.get_user_by_email(email)
        if not user:
            # Timing-safe: still hash even if user not found
            AuthService.verify_password(password, "dummy$deadbeef" * 4)
            return {"success": False, "error": "Invalid email or password."}

        if not AuthService.verify_password(password, user["password_hash"]):
            return {"success": False, "error": "Invalid email or password."}

        token = AuthService.generate_token()
        AuthService.store_token(token, user["id"])
        DatabaseService.record_login(user["id"])

        return {
            "success": True,
            "user": {
                "id": user["id"],
                "first_name": user["first_name"],
                "last_name": user["last_name"],
                "company": user["company"],
                "email": user["email"],
                "token": token
            }
        }

    # ── Logout ────────────────────────────────────────────────

    @staticmethod
    def logout(token: str):
        if token:
            AuthService.revoke_token(token)
