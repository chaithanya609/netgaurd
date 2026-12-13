"""Cryptographic utilities, SHA-256 baseline hashing, diffing, and RBAC helpers."""
import difflib
import hashlib
import hmac
import os
import secrets
from functools import wraps
from typing import Callable, Dict, List


def sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def hash_password_scrypt(password: str) -> str:
    salt = secrets.token_hex(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1, dklen=64)
    return f"{salt}:{derived.hex()}"


def verify_password_scrypt(password: str, stored_hash: str) -> bool:
    try:
        salt, key_hex = stored_hash.split(":", 1)
        expected = bytes.fromhex(key_hex)
        derived = hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1, dklen=64)
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


def compute_config_diff(old_text: str, new_text: str) -> Dict[str, object]:
    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    diff_lines = list(difflib.unified_diff(old_lines, new_lines, fromfile="baseline", tofile="current", lineterm=""))
    added = sum(1 for l in diff_lines if l.startswith("+") and not l.startswith("+++"))
    removed = sum(1 for l in diff_lines if l.startswith("-") and not l.startswith("---"))
    return {
        "diff_lines": diff_lines,
        "added": added,
        "removed": removed,
        "summary": f"+{added} lines added, -{removed} lines removed",
    }


def validate_config_policy(config_text: str) -> Dict[str, object]:
    errors: List[str] = []
    warnings: List[str] = []
    lower = config_text.lower()
    if len([l for l in config_text.splitlines() if l.strip()]) < 2:
        errors.append("Configuration must contain at least 2 valid directives.")
    if "transport input telnet" in lower or "telnet enable" in lower:
        errors.append("Policy violation: Plaintext Telnet is prohibited. Use SSHv2.")
    if "ip http server" in lower and "no ip http server" not in lower:
        errors.append("Policy violation: Unencrypted HTTP management server detected.")
    if "snmp-server community public" in lower or "snmp-server community private" in lower:
        errors.append("Policy violation: Default SNMP community string detected.")
    if "permit ip any any" in lower:
        warnings.append("Broad wildcard rule 'permit ip any any' detected.")
    return {"valid": len(errors) == 0, "errors": errors, "warnings": warnings}


def check_role_permission(user_role: str, allowed_roles: List[str]) -> bool:
    return user_role in allowed_roles


def require_roles(allowed_roles: List[str]) -> Callable:
    """Framework-agnostic RBAC decorator pattern for Flask views."""
    def decorator(fn: Callable) -> Callable:
        @wraps(fn)
        def wrapper(*args, **kwargs):
            from flask import jsonify, session
            role = session.get("role")
            if not role or role not in allowed_roles:
                return jsonify({"error": "Insufficient role permissions"}), 403
            return fn(*args, **kwargs)
        return wrapper
    return decorator
