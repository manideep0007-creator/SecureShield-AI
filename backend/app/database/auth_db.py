import hashlib
import logging
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Tuple, Dict, Any, Iterator

from app.config.config import settings

logger = logging.getLogger(__name__)

# PBKDF2 Iteration Counts (OWASP recommended baseline)
CURRENT_ITERATIONS = 310_000
LEGACY_ITERATIONS = 100_000


def get_data_dir() -> Path:
    data_dir_path = Path(settings.resolved_data_dir)
    data_dir_path.mkdir(parents=True, exist_ok=True)
    return data_dir_path


def get_auth_db_path() -> Path:
    return get_data_dir() / "auth.db"


def get_user_dbs_dir() -> Path:
    users_dir = get_data_dir() / "users"
    users_dir.mkdir(parents=True, exist_ok=True)
    return users_dir


# For backward compatibility in tests
AUTH_DB_PATH = property(lambda self: get_auth_db_path())
USER_DBS_DIR = property(lambda self: get_user_dbs_dir())


def get_current_iso_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def get_db_connection(db_path: Path | str) -> Iterator[sqlite3.Connection]:
    """Thread-safe SQLite connection context manager with WAL mode, transaction safety, and guaranteed close."""
    conn = sqlite3.connect(str(db_path), timeout=15.0)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def hash_session_token(token: str) -> str:
    """Computes the SHA-256 hex digest of a session token for secure storage and lookup."""
    return hashlib.sha256(token.strip().encode("utf-8")).hexdigest()


def init_auth_db() -> None:
    auth_path = get_auth_db_path()
    get_user_dbs_dir()

    with get_db_connection(auth_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT,
                full_name TEXT NOT NULL,
                provider TEXT NOT NULL DEFAULT 'local',
                google_sub TEXT,
                db_file TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_login_at TEXT NOT NULL
            )
        """)
        cursor.execute("PRAGMA table_info(users)")
        existing_cols = {row[1] for row in cursor.fetchall()}
        if "google_sub" not in existing_cols:
            cursor.execute("ALTER TABLE users ADD COLUMN google_sub TEXT")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)")
        cursor.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_sub ON users(google_sub) WHERE google_sub IS NOT NULL"
        )

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at)")

        # Migrate any legacy plaintext session tokens to SHA-256 hashes without invalidating active sessions
        cursor.execute("SELECT token FROM sessions")
        existing_tokens = [row[0] for row in cursor.fetchall()]
        for raw_or_hashed in existing_tokens:
            if not re.fullmatch(r"[0-9a-f]{64}", raw_or_hashed or ""):
                hashed = hash_session_token(raw_or_hashed)
                try:
                    cursor.execute("UPDATE sessions SET token = ? WHERE token = ?", (hashed, raw_or_hashed))
                except sqlite3.IntegrityError:
                    cursor.execute("DELETE FROM sessions WHERE token = ?", (raw_or_hashed,))
        conn.commit()


def hash_password(password: str) -> str:
    """Hashes password with random salt using PBKDF2-HMAC-SHA256 (310,000 rounds)."""
    salt = secrets.token_hex(16)
    key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        CURRENT_ITERATIONS
    ).hex()
    return f"pbkdf2_sha256${CURRENT_ITERATIONS}${salt}${key}"


def verify_password(password: str, stored_hash: str) -> bool:
    """
    Verifies password against stored hash with backward compatibility
    for both legacy (100,000 rounds) and current (310,000 rounds) formats.
    """
    if not stored_hash:
        return False

    parts = stored_hash.split("$")
    if len(parts) == 4 and parts[0] == "pbkdf2_sha256":
        # Format: pbkdf2_sha256$<iterations>$<salt>$<key>
        try:
            iterations = int(parts[1])
        except ValueError:
            return False
        salt = parts[2]
        expected_key = parts[3]
        recalculated = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            iterations
        ).hex()
        return secrets.compare_digest(recalculated, expected_key)
    elif len(parts) == 2:
        # Legacy format: <salt>$<key> (100,000 rounds)
        salt, expected_key = parts
        recalculated = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            LEGACY_ITERATIONS
        ).hex()
        return secrets.compare_digest(recalculated, expected_key)

    return False


def init_user_isolated_db(user_id: str) -> str:
    """
    Initializes an isolated SQLite database per user.
    Validates user_id format to prevent directory traversal attacks.
    """
    if not re.match(r"^usr_[a-zA-Z0-9_-]{8,64}$", user_id):
        raise ValueError(f"Invalid user_id format: potential path traversal prevented: {user_id}")

    users_dir = get_user_dbs_dir()
    db_file_name = f"{user_id}.db"
    db_path = users_dir / db_file_name

    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_scans (
                scan_id TEXT PRIMARY KEY,
                scan_type TEXT NOT NULL,
                target TEXT NOT NULL,
                threat_level TEXT NOT NULL,
                threat_score REAL NOT NULL,
                details_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_user_scans_date ON user_scans(created_at DESC)")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_telemetry (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                event_data TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        conn.commit()

    return str(db_path)


def get_user_db_path(user_id: str) -> Path:
    if not re.match(r"^usr_[a-zA-Z0-9_-]{8,64}$", user_id):
        raise ValueError(f"Invalid user_id format: potential path traversal prevented: {user_id}")
    return get_user_dbs_dir() / f"{user_id}.db"


def save_user_scan(
    user_id: str,
    scan_id: str,
    scan_type: str,
    target: str,
    threat_level: str,
    threat_score: float,
    details_json: str = "{}"
) -> None:
    db_path = get_user_db_path(user_id)
    if not db_path.exists():
        init_user_isolated_db(user_id)
    now = get_current_iso_timestamp()
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO user_scans (scan_id, scan_type, target, threat_level, threat_score, details_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (scan_id, scan_type, target, threat_level, threat_score, details_json, now))
        conn.commit()


def get_user_scans(user_id: str, limit: int = 50) -> list[dict]:
    db_path = get_user_db_path(user_id)
    if not db_path.exists():
        return []
    with get_db_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM user_scans ORDER BY created_at DESC LIMIT ?", (limit,))
        return [dict(row) for row in cursor.fetchall()]


def save_user_telemetry(user_id: str, event_type: str, event_data: str) -> None:
    db_path = get_user_db_path(user_id)
    if not db_path.exists():
        init_user_isolated_db(user_id)
    now = get_current_iso_timestamp()
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO user_telemetry (event_type, event_data, timestamp)
            VALUES (?, ?, ?)
        """, (event_type, event_data, now))
        conn.commit()


def get_user_telemetry(user_id: str, limit: int = 50) -> list[dict]:
    db_path = get_user_db_path(user_id)
    if not db_path.exists():
        return []
    with get_db_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM user_telemetry ORDER BY timestamp DESC LIMIT ?", (limit,))
        return [dict(row) for row in cursor.fetchall()]


def set_user_setting(user_id: str, key: str, value: str) -> None:
    db_path = get_user_db_path(user_id)
    if not db_path.exists():
        init_user_isolated_db(user_id)
    now = get_current_iso_timestamp()
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO user_settings (key, value, updated_at)
            VALUES (?, ?, ?)
        """, (key, value, now))
        conn.commit()


def get_user_settings(user_id: str) -> dict[str, str]:
    db_path = get_user_db_path(user_id)
    if not db_path.exists():
        return {}
    with get_db_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT key, value FROM user_settings")
        return {row["key"]: row["value"] for row in cursor.fetchall()}


def get_user_by_email(email: str) -> Optional[Dict[str, Any]]:
    init_auth_db()
    clean_email = email.strip().lower()
    with get_db_connection(get_auth_db_path()) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE LOWER(email) = ?", (clean_email,))
        row = cursor.fetchone()
        if row:
            return dict(row)
    return None


def get_user_by_id(user_id: str) -> Optional[Dict[str, Any]]:
    init_auth_db()
    with get_db_connection(get_auth_db_path()) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE user_id = ?", (user_id,))
        row = cursor.fetchone()
        if row:
            return dict(row)
    return None


def get_user_by_google_sub(google_sub: str) -> Optional[Dict[str, Any]]:
    init_auth_db()
    clean_sub = (google_sub or "").strip()
    if not clean_sub:
        return None
    with get_db_connection(get_auth_db_path()) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE google_sub = ?", (clean_sub,))
        row = cursor.fetchone()
        if row:
            return dict(row)
    return None


def create_user(
    email: str,
    password: Optional[str] = None,
    full_name: str = "",
    provider: str = "local",
    google_sub: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Creates a new user record atomically.
    Raises ValueError('user_already_exists') if email or google_sub is already taken.
    """
    init_auth_db()
    clean_email = email.strip().lower()
    clean_sub = google_sub.strip() if google_sub and google_sub.strip() else None
    user_id = f"usr_{secrets.token_hex(12)}"
    now = get_current_iso_timestamp()
    pwd_hash = hash_password(password) if password else None
    display_name = full_name.strip() if full_name and full_name.strip() else clean_email.split("@")[0].capitalize()

    # Initialize user's separate isolated database
    db_path = init_user_isolated_db(user_id)

    try:
        with get_db_connection(get_auth_db_path()) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO users (user_id, email, password_hash, full_name, provider, google_sub, db_file, created_at, last_login_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (user_id, clean_email, pwd_hash, display_name, provider, clean_sub, db_path, now, now))
            conn.commit()
    except sqlite3.IntegrityError:
        raise ValueError("user_already_exists")

    return {
        "user_id": user_id,
        "email": clean_email,
        "full_name": display_name,
        "provider": provider,
        "google_sub": clean_sub,
        "db_file": db_path,
        "created_at": now,
        "last_login_at": now
    }


def authenticate_user(
    email: str,
    password: str
) -> Tuple[bool, Optional[Dict[str, Any]], str]:
    """
    Strict user authentication (Phase 1: Separate registration and login):
    - Rejects non-existent accounts (does NOT auto-create).
    - Rejects password login on Google accounts without a configured password.
    - Verifies password against cryptographic hash.
    Returns (success, user_dict, status_message)
    """
    clean_email = email.strip().lower()
    user = get_user_by_email(clean_email)

    if not user:
        return False, None, "user_not_found"

    # Reject accounts that have no password (e.g. Google-only sign-ins)
    stored_hash = user.get("password_hash")
    if not stored_hash:
        return False, None, "no_password_set"

    # Verify password securely
    if not verify_password(password, stored_hash):
        return False, None, "invalid_password"

    # Update last login timestamp
    now = get_current_iso_timestamp()
    with get_db_connection(get_auth_db_path()) as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE users SET last_login_at = ? WHERE user_id = ?", (now, user["user_id"]))
        conn.commit()
    user["last_login_at"] = now
    return True, user, "authenticated"


def authenticate_or_auto_register(
    email: str,
    password: str,
    full_name: Optional[str] = None
) -> Tuple[bool, Optional[Dict[str, Any]], str]:
    """
    Deprecated helper kept for interface compatibility; forwards to strict authenticate_user.
    """
    return authenticate_user(email, password)


def authenticate_or_create_google_user(
    email: str,
    full_name: str = "",
    google_sub: Optional[str] = None,
    google_id: Optional[str] = None,
) -> Tuple[Dict[str, Any], str]:
    """
    Authenticates an existing Google user by stable Google `sub` (or provisions a new one atomically).
    Never silently links an existing email/password ('local') account solely because emails match.
    """
    init_auth_db()
    clean_email = email.strip().lower()
    effective_sub = (google_sub or google_id or "").strip() or None
    now = get_current_iso_timestamp()
    display_name = full_name.strip() if full_name and full_name.strip() else clean_email.split("@")[0].capitalize()

    with get_db_connection(get_auth_db_path()) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE")
        cursor = conn.cursor()

        # 1. Primary lookup by stable Google subject identifier (sub)
        if effective_sub:
            cursor.execute("SELECT * FROM users WHERE google_sub = ?", (effective_sub,))
            row = cursor.fetchone()
            if row:
                user = dict(row)
                cursor.execute(
                    "UPDATE users SET last_login_at = ? WHERE user_id = ?",
                    (now, user["user_id"]),
                )
                user["last_login_at"] = now
                return user, "authenticated"

        # 2. Check existing user by email
        cursor.execute("SELECT * FROM users WHERE LOWER(email) = ?", (clean_email,))
        email_row = cursor.fetchone()
        if email_row:
            existing = dict(email_row)
            if existing.get("provider") == "local" and not existing.get("google_sub"):
                # Do not silently link local email/password accounts solely on email match
                raise ValueError("account_linking_required")

            # Existing Google account (e.g. legacy row before google_sub migration)
            if effective_sub and not existing.get("google_sub"):
                cursor.execute(
                    "UPDATE users SET last_login_at = ?, google_sub = ? WHERE user_id = ?",
                    (now, effective_sub, existing["user_id"]),
                )
                existing["google_sub"] = effective_sub
            else:
                cursor.execute(
                    "UPDATE users SET last_login_at = ? WHERE user_id = ?",
                    (now, existing["user_id"]),
                )
            existing["last_login_at"] = now
            return existing, "authenticated"

        # 3. Atomically create new Google user inside the IMMEDIATE transaction
        user_id = f"usr_{secrets.token_hex(12)}"
        db_path = init_user_isolated_db(user_id)
        cursor.execute(
            """
            INSERT INTO users (user_id, email, password_hash, full_name, provider, google_sub, db_file, created_at, last_login_at)
            VALUES (?, ?, NULL, ?, 'google', ?, ?, ?, ?)
            """,
            (user_id, clean_email, display_name, effective_sub, db_path, now, now),
        )
        return {
            "user_id": user_id,
            "email": clean_email,
            "full_name": display_name,
            "provider": "google",
            "google_sub": effective_sub,
            "db_file": db_path,
            "created_at": now,
            "last_login_at": now,
        }, "auto_created"


def create_session(user_id: str, duration_seconds: int = 30 * 86400) -> str:
    """Generates an unguessable CSPRNG session token with expiration, storing only its SHA-256 hash."""
    init_auth_db()
    clean_expired_sessions()
    token = f"ss_token_{secrets.token_urlsafe(32)}"
    token_hash = hash_session_token(token)
    created_at = get_current_iso_timestamp()
    expires_at = datetime.fromtimestamp(time.time() + duration_seconds, tz=timezone.utc).isoformat()

    with get_db_connection(get_auth_db_path()) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO sessions (token, user_id, created_at, expires_at)
            VALUES (?, ?, ?, ?)
        """, (token_hash, user_id, created_at, expires_at))
        conn.commit()

    return token


def get_user_from_token(token: str) -> Optional[Dict[str, Any]]:
    """Resolves active user session by hashing the token; returns None if invalid or expired."""
    if not token or not token.strip():
        return None
    init_auth_db()
    token_hash = hash_session_token(token)
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()

    with get_db_connection(get_auth_db_path()) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("""
            SELECT u.*, s.expires_at AS session_expires_at FROM users u
            JOIN sessions s ON u.user_id = s.user_id
            WHERE s.token = ? AND s.expires_at > ?
        """, (token_hash, now_iso))
        row = cursor.fetchone()
        if row:
            row_dict = dict(row)
            expires_raw = row_dict.pop("session_expires_at", None)
            if expires_raw:
                try:
                    exp_dt = datetime.fromisoformat(expires_raw)
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                    if exp_dt <= now:
                        return None
                except ValueError:
                    return None
            return row_dict
    return None


def invalidate_session(token: str) -> bool:
    """Revokes a session token immediately on logout using its SHA-256 hash."""
    if not token or not token.strip():
        return False
    init_auth_db()
    token_hash = hash_session_token(token)
    with get_db_connection(get_auth_db_path()) as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM sessions WHERE token = ?", (token_hash,))
        conn.commit()
        return cursor.rowcount > 0


def clean_expired_sessions() -> int:
    """Removes expired sessions to prevent database bloat."""
    now_iso = get_current_iso_timestamp()
    try:
        with get_db_connection(get_auth_db_path()) as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_iso,))
            conn.commit()
            return cursor.rowcount
    except Exception as exc:
        logger.warning("Session cleanup encountered non-fatal error: %s", exc)
        return 0
