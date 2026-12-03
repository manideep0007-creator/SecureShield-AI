import base64
import hashlib
import hmac
import json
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

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS gmail_push_devices (
                user_id TEXT NOT NULL,
                account_hash TEXT NOT NULL,
                fcm_token TEXT NOT NULL,
                watch_expiration_ms INTEGER NOT NULL DEFAULT 0,
                last_history_id TEXT,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (user_id, account_hash, fcm_token),
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_gmail_push_account_hash ON gmail_push_devices(account_hash)")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS gmail_pubsub_events (
                message_id TEXT PRIMARY KEY,
                account_hash TEXT NOT NULL,
                history_id INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING',
                attempts INTEGER NOT NULL DEFAULT 0,
                next_retry_at REAL NOT NULL DEFAULT 0,
                claimed_by TEXT,
                claimed_at REAL NOT NULL DEFAULT 0,
                last_error TEXT,
                received_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        cursor.execute("PRAGMA table_info(gmail_pubsub_events)")
        pubsub_cols = {row[1] for row in cursor.fetchall()}
        if "status" not in pubsub_cols:
            cursor.execute("ALTER TABLE gmail_pubsub_events ADD COLUMN status TEXT NOT NULL DEFAULT 'PENDING'")
        if "attempts" not in pubsub_cols:
            cursor.execute("ALTER TABLE gmail_pubsub_events ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0")
        if "next_retry_at" not in pubsub_cols:
            cursor.execute("ALTER TABLE gmail_pubsub_events ADD COLUMN next_retry_at REAL NOT NULL DEFAULT 0")
        if "claimed_by" not in pubsub_cols:
            cursor.execute("ALTER TABLE gmail_pubsub_events ADD COLUMN claimed_by TEXT")
        if "claimed_at" not in pubsub_cols:
            cursor.execute("ALTER TABLE gmail_pubsub_events ADD COLUMN claimed_at REAL NOT NULL DEFAULT 0")
        if "last_error" not in pubsub_cols:
            cursor.execute("ALTER TABLE gmail_pubsub_events ADD COLUMN last_error TEXT")
        if "updated_at" not in pubsub_cols:
            cursor.execute("ALTER TABLE gmail_pubsub_events ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_gmail_pubsub_account_hist ON gmail_pubsub_events(account_hash, history_id)")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS schema_migrations (
                migration_id TEXT PRIMARY KEY,
                applied_at TEXT NOT NULL
            )
        """)
        legacy_mig_id = "2026_12_02_purge_legacy_sha256_gmail_push_devices"
        applied = cursor.execute(
            "SELECT 1 FROM schema_migrations WHERE migration_id = ?",
            (legacy_mig_id,),
        ).fetchone()
        if not applied:
            # Unsalted SHA-256 device rows cannot be safely converted to keyed HMAC-SHA256
            # without the original Gmail identity; purge once so devices re-register cleanly.
            cursor.execute("DELETE FROM gmail_push_devices")
            cursor.execute(
                "INSERT INTO schema_migrations (migration_id, applied_at) VALUES (?, ?)",
                (legacy_mig_id, get_current_iso_timestamp()),
            )

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS revoked_sessions (
                token_hash TEXT PRIMARY KEY,
                revoked_at TEXT NOT NULL
            )
        """)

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


def _get_session_signing_key() -> bytes:
    """Derive a stable HMAC signing key from server config so sessions survive ephemeral restarts."""
    secret = (os.getenv("SESSION_SIGNING_SECRET") or settings.API_KEY or "").strip()
    return hashlib.sha256(f"secureshield-session:{secret}".encode("utf-8")).digest()


def _sign_session_payload(payload: Dict[str, Any]) -> str:
    raw_json = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64_payload = base64.urlsafe_b64encode(raw_json).decode("ascii").rstrip("=")
    sig = hmac.new(_get_session_signing_key(), b64_payload.encode("ascii"), hashlib.sha256).digest()
    b64_sig = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"ss_token_{b64_payload}.{b64_sig}"


def _verify_signed_session_token(token: str) -> Optional[Dict[str, Any]]:
    if not token.startswith("ss_token_") or "." not in token:
        return None
    body = token[len("ss_token_"):]
    parts = body.split(".", 1)
    if len(parts) != 2:
        return None
    b64_payload, b64_sig = parts
    if not b64_payload or not b64_sig:
        return None
    expected_sig = hmac.new(_get_session_signing_key(), b64_payload.encode("ascii"), hashlib.sha256).digest()
    expected_b64 = base64.urlsafe_b64encode(expected_sig).decode("ascii").rstrip("=")
    if not hmac.compare_digest(b64_sig, expected_b64):
        return None
    try:
        padded = b64_payload + "=" * ((4 - len(b64_payload) % 4) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        if not isinstance(payload, dict) or not payload.get("uid"):
            return None
        exp = float(payload.get("exp", 0))
        if exp <= time.time():
            return None
        return payload
    except Exception:
        return None


def create_session(user_id: str, duration_seconds: int = 30 * 86400) -> str:
    """Generates an HMAC-signed session token with expiration, storing only its SHA-256 hash."""
    init_auth_db()
    clean_expired_sessions()
    created_at = get_current_iso_timestamp()
    exp_ts = time.time() + duration_seconds
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc).isoformat()

    user_claims: Dict[str, Any] = {
        "uid": user_id,
        "exp": int(exp_ts),
        "jti": secrets.token_hex(8),
    }
    with get_db_connection(get_auth_db_path()) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        u_row = cursor.execute(
            "SELECT email, full_name, provider, google_sub, db_file, created_at FROM users WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        if u_row:
            user_claims["email"] = u_row["email"]
            user_claims["name"] = u_row["full_name"]
            user_claims["provider"] = u_row["provider"]
            user_claims["db"] = u_row["db_file"]
            if u_row["google_sub"]:
                user_claims["sub"] = u_row["google_sub"]

        token = _sign_session_payload(user_claims)
        token_hash = hash_session_token(token)
        cursor.execute("""
            INSERT INTO sessions (token, user_id, created_at, expires_at)
            VALUES (?, ?, ?, ?)
        """, (token_hash, user_id, created_at, expires_at))
        conn.commit()

    return token


def get_user_from_token(token: str) -> Optional[Dict[str, Any]]:
    """Resolves active user session by hashing the token; rehydrates signed sessions after ephemeral restarts."""
    if not token or not token.strip():
        return None
    init_auth_db()
    token_hash = hash_session_token(token)
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()

    with get_db_connection(get_auth_db_path()) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        # Respect explicit logout revocation
        if cursor.execute("SELECT 1 FROM revoked_sessions WHERE token_hash = ?", (token_hash,)).fetchone():
            return None

        cursor.execute("""
            SELECT u.*, s.expires_at AS session_expires_at FROM users u
            JOIN sessions s ON u.user_id = s.user_id
            WHERE s.token = ?
        """, (token_hash,))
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

        # Fallback: if ephemeral SQLite was wiped (e.g. Render Free Tier restart), verify HMAC-signed token
        claims = _verify_signed_session_token(token.strip())
        if not claims:
            return None

        uid = str(claims["uid"])
        email = str(claims.get("email") or f"{uid}@secureshield.local")
        full_name = str(claims.get("name") or email.split("@")[0])
        provider = str(claims.get("provider") or "email")
        google_sub = claims.get("sub")
        db_file = str(claims.get("db") or get_user_vault_db_path(uid))
        exp_iso = datetime.fromtimestamp(float(claims["exp"]), tz=timezone.utc).isoformat()

        existing_user = cursor.execute("SELECT * FROM users WHERE user_id = ?", (uid,)).fetchone()
        if not existing_user:
            cursor.execute(
                """
                INSERT OR IGNORE INTO users
                (user_id, email, full_name, password_hash, provider, google_sub, db_file, created_at, last_login_at)
                VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?)
                """,
                (uid, email, full_name, provider, google_sub, db_file, now_iso, now_iso),
            )
        cursor.execute(
            "INSERT OR IGNORE INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (token_hash, uid, now_iso, exp_iso),
        )
        conn.commit()

        rehydrated = cursor.execute("SELECT * FROM users WHERE user_id = ?", (uid,)).fetchone()
        return dict(rehydrated) if rehydrated else None


def invalidate_session(token: str) -> bool:
    """Revokes a session token immediately on logout using its SHA-256 hash."""
    if not token or not token.strip():
        return False
    init_auth_db()
    token_hash = hash_session_token(token)
    with get_db_connection(get_auth_db_path()) as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM sessions WHERE token = ?", (token_hash,))
        deleted = cursor.rowcount > 0
        if deleted:
            cursor.execute(
                "INSERT OR IGNORE INTO revoked_sessions (token_hash, revoked_at) VALUES (?, ?)",
                (token_hash, get_current_iso_timestamp()),
            )
        conn.commit()
        return deleted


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


def _get_gmail_hmac_secret() -> bytes:
    configured = (os.getenv("GMAIL_ACCOUNT_HMAC_SECRET") or settings.GMAIL_ACCOUNT_HMAC_SECRET or "").strip()
    if configured:
        return configured.encode("utf-8")
    if settings.is_production():
        raise RuntimeError("GMAIL_ACCOUNT_HMAC_SECRET must be explicitly configured in production.")
    # Deterministic dev-only fallback secret (distinct from plain unsalted SHA-256)
    return b"secureshield-dev-gmail-hmac-secret-2026"


def hash_gmail_account(email: str) -> str:
    """Returns a keyed HMAC-SHA256 hex digest for a normalized Gmail address."""
    normalized = email.strip().lower().encode("utf-8")
    return hmac.new(_get_gmail_hmac_secret(), normalized, hashlib.sha256).hexdigest()


def register_gmail_push_device(
    user_id: str,
    account_hash: str,
    fcm_token: str,
    watch_expiration_ms: int = 0,
    last_history_id: str | None = None,
    previous_fcm_token: str | None = None,
) -> None:
    init_auth_db()
    now_iso = get_current_iso_timestamp()
    norm_hash = account_hash.strip().lower()
    clean_token = fcm_token.strip()
    with get_db_connection(get_auth_db_path()) as conn:
        if previous_fcm_token and previous_fcm_token.strip() and previous_fcm_token.strip() != clean_token:
            conn.execute(
                "DELETE FROM gmail_push_devices WHERE user_id = ? AND account_hash = ? AND fcm_token = ?",
                (user_id, norm_hash, previous_fcm_token.strip()),
            )
        conn.execute(
            """
            INSERT INTO gmail_push_devices (user_id, account_hash, fcm_token, watch_expiration_ms, last_history_id, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, account_hash, fcm_token) DO UPDATE SET
                watch_expiration_ms = excluded.watch_expiration_ms,
                last_history_id = COALESCE(excluded.last_history_id, gmail_push_devices.last_history_id),
                updated_at = excluded.updated_at
            """,
            (user_id, norm_hash, clean_token, int(watch_expiration_ms or 0), last_history_id, now_iso),
        )


def delete_fcm_token(fcm_token: str) -> int:
    """Removes a permanently invalid/unregistered FCM token across device mappings."""
    if not fcm_token or not fcm_token.strip():
        return 0
    init_auth_db()
    with get_db_connection(get_auth_db_path()) as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM gmail_push_devices WHERE fcm_token = ?", (fcm_token.strip(),))
        return cursor.rowcount


def unregister_gmail_push_device(
    user_id: str,
    account_hash: str | None = None,
    fcm_token: str | None = None,
) -> int:
    init_auth_db()
    with get_db_connection(get_auth_db_path()) as conn:
        cursor = conn.cursor()
        if account_hash and fcm_token:
            cursor.execute(
                "DELETE FROM gmail_push_devices WHERE user_id = ? AND account_hash = ? AND fcm_token = ?",
                (user_id, account_hash.strip().lower(), fcm_token.strip()),
            )
        elif account_hash:
            cursor.execute(
                "DELETE FROM gmail_push_devices WHERE user_id = ? AND account_hash = ?",
                (user_id, account_hash.strip().lower()),
            )
        else:
            cursor.execute("DELETE FROM gmail_push_devices WHERE user_id = ?", (user_id,))
        return cursor.rowcount


def get_fcm_tokens_for_account_hash(account_hash: str) -> list[str]:
    init_auth_db()
    with get_db_connection(get_auth_db_path()) as conn:
        rows = conn.execute(
            "SELECT DISTINCT fcm_token FROM gmail_push_devices WHERE account_hash = ?",
            (account_hash.strip().lower(),),
        ).fetchall()
        return [r[0] for r in rows if r[0]]


CLAIM_LEASE_SECONDS = 60.0


def begin_pubsub_event(
    message_id: str,
    account_hash: str,
    history_id: int,
    worker_id: str = "webhook",
    now_ts: float | None = None,
) -> str:
    """
    Durably records and atomically claims a Pub/Sub event before delivery.
    Returns one of: 'PROCESS', 'DUPLICATE_IGNORED', 'STALE_HISTORY'.
    """
    init_auth_db()
    now_iso = get_current_iso_timestamp()
    now_val = time.time() if now_ts is None else now_ts
    norm_hash = account_hash.strip().lower()
    clean_id = message_id.strip()
    with get_db_connection(get_auth_db_path()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        cursor = conn.cursor()
        existing = cursor.execute(
            "SELECT status, claimed_at FROM gmail_pubsub_events WHERE message_id = ?",
            (clean_id,),
        ).fetchone()
        if existing:
            status, claimed_at = existing[0], float(existing[1] or 0.0)
            if status in ("DISPATCHED", "NO_DEVICES", "FAILED"):
                return "DUPLICATE_IGNORED"
            if status == "PROCESSING" and (now_val - claimed_at) < CLAIM_LEASE_SECONDS:
                return "DUPLICATE_IGNORED"
            # PENDING, RETRY_REQUIRED, or expired PROCESSING lease -> claim atomically
            cursor.execute(
                """
                UPDATE gmail_pubsub_events
                SET status = 'PROCESSING', claimed_by = ?, claimed_at = ?, updated_at = ?
                WHERE message_id = ?
                """,
                (worker_id, now_val, now_iso, clean_id),
            )
            return "PROCESS"

        row = cursor.execute(
            "SELECT MAX(history_id) FROM gmail_pubsub_events WHERE account_hash = ? AND status IN ('DISPATCHED', 'NO_DEVICES')",
            (norm_hash,),
        ).fetchone()
        prev_max = int(row[0]) if row and row[0] is not None else 0
        if int(history_id) <= prev_max:
            return "STALE_HISTORY"

        cursor.execute(
            """
            INSERT INTO gmail_pubsub_events (
                message_id, account_hash, history_id, status, attempts, next_retry_at,
                claimed_by, claimed_at, received_at, updated_at
            )
            VALUES (?, ?, ?, 'PROCESSING', 0, 0, ?, ?, ?, ?)
            """,
            (clean_id, norm_hash, int(history_id), worker_id, now_val, now_iso, now_iso),
        )
        return "PROCESS"


def claim_due_pubsub_events(
    worker_id: str,
    now_ts: float | None = None,
    limit: int = 20,
) -> list[dict[str, Any]]:
    """
    Atomically claims due PENDING, RETRY_REQUIRED, or lease-expired PROCESSING events
    using BEGIN IMMEDIATE so concurrent Uvicorn workers cannot claim the same event.
    """
    init_auth_db()
    now_val = time.time() if now_ts is None else now_ts
    lease_cutoff = now_val - CLAIM_LEASE_SECONDS
    now_iso = get_current_iso_timestamp()
    with get_db_connection(get_auth_db_path()) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute(
            """
            SELECT * FROM gmail_pubsub_events
            WHERE (status IN ('PENDING', 'RETRY_REQUIRED') AND next_retry_at <= ?)
               OR (status = 'PROCESSING' AND claimed_at <= ?)
            ORDER BY received_at ASC
            LIMIT ?
            """,
            (now_val, lease_cutoff, int(limit)),
        ).fetchall()
        claimed = [dict(r) for r in rows]
        if claimed:
            ids = [r["message_id"] for r in claimed]
            placeholders = ",".join("?" for _ in ids)
            conn.execute(
                f"""
                UPDATE gmail_pubsub_events
                SET status = 'PROCESSING', claimed_by = ?, claimed_at = ?, updated_at = ?
                WHERE message_id IN ({placeholders})
                """,
                [worker_id, now_val, now_iso, *ids],
            )
        return claimed


def update_pubsub_event_state(
    message_id: str,
    status: str,
    attempts: int | None = None,
    next_retry_at: float = 0.0,
    last_error: str | None = None,
) -> None:
    init_auth_db()
    now_iso = get_current_iso_timestamp()
    with get_db_connection(get_auth_db_path()) as conn:
        if attempts is not None:
            conn.execute(
                """
                UPDATE gmail_pubsub_events
                SET status = ?, attempts = ?, next_retry_at = ?, last_error = ?, updated_at = ?
                WHERE message_id = ?
                """,
                (status, int(attempts), float(next_retry_at), last_error, now_iso, message_id.strip()),
            )
        else:
            conn.execute(
                """
                UPDATE gmail_pubsub_events
                SET status = ?, next_retry_at = ?, last_error = ?, updated_at = ?
                WHERE message_id = ?
                """,
                (status, float(next_retry_at), last_error, now_iso, message_id.strip()),
            )


def get_pubsub_event(message_id: str) -> dict[str, Any] | None:
    init_auth_db()
    with get_db_connection(get_auth_db_path()) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM gmail_pubsub_events WHERE message_id = ?",
            (message_id.strip(),),
        ).fetchone()
        return dict(row) if row else None


def get_retryable_pubsub_events(now_ts: float | None = None, limit: int = 20) -> list[dict[str, Any]]:
    init_auth_db()
    now_val = time.time() if now_ts is None else now_ts
    with get_db_connection(get_auth_db_path()) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT * FROM gmail_pubsub_events
            WHERE status IN ('PENDING', 'RETRY_REQUIRED') AND next_retry_at <= ?
            ORDER BY received_at ASC
            LIMIT ?
            """,
            (now_val, int(limit)),
        ).fetchall()
        return [dict(r) for r in rows]
