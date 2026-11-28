import hashlib
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
import pytest

from app.config.config import Settings, settings
from app.api.security import verify_api_key_header
from app.database.auth_db import (
    create_session,
    create_user,
    get_auth_db_path,
    get_user_from_token,
    hash_session_token,
    init_auth_db,
    invalidate_session,
)
from main import app, init_databases


class TestProductionConfigAndApiKeySecurity:
    def test_production_rejects_missing_weak_or_known_insecure_api_keys(self):
        for bad_key in [
            "",
            "   ",
            "short",
            "secureshield_dev_secret_key_2026",
            "secureshield_render_prod_key_2026_x89a",
            "your_secureshield_api_key_here",
            "test-api-key",
        ]:
            s = Settings(
                ENVIRONMENT="production",
                API_KEY=bad_key,
                GOOGLE_CLIENT_ID="valid-prod-client.apps.googleusercontent.com",
            )
            with pytest.raises(ValueError, match="API_KEY"):
                s.validate_production_configuration()

    def test_production_accepts_strong_non_default_api_key(self):
        s = Settings(
            ENVIRONMENT="production",
            API_KEY="prod_strong_random_key_9f8e7d6c5b4a3210",
            GOOGLE_CLIENT_ID="valid-prod-client.apps.googleusercontent.com",
        )
        s.validate_production_configuration()

    def test_verify_api_key_header_never_falls_back_in_production(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setenv("API_KEY", "")
        monkeypatch.setattr(settings, "ENVIRONMENT", "production")
        monkeypatch.setattr(settings, "API_KEY", None)

        assert verify_api_key_header("secureshield_dev_secret_key_2026") is False
        assert verify_api_key_header("secureshield_render_prod_key_2026_x89a") is False
        assert verify_api_key_header("") is False

        strong = "prod_strong_random_key_9f8e7d6c5b4a3210"
        monkeypatch.setenv("API_KEY", strong)
        assert verify_api_key_header(strong) is True

    def test_render_startup_does_not_bypass_production_validation(self, monkeypatch):
        monkeypatch.setenv("RENDER", "true")
        monkeypatch.setattr(settings, "ENVIRONMENT", "production")
        monkeypatch.setattr(settings, "API_KEY", "secureshield_dev_secret_key_2026")
        with pytest.raises(ValueError, match="API_KEY"):
            with TestClient(app):
                pass


class TestDatabaseInitializationSecurity:
    def test_essential_db_failure_aborts_startup(self, monkeypatch):
        import app.database.auth_db as auth_db

        def broken_init():
            raise sqlite3.OperationalError("disk I/O error")

        monkeypatch.setattr(auth_db, "init_auth_db", broken_init)
        with pytest.raises(RuntimeError, match="auth_db"):
            init_databases()

    def test_optional_db_failure_degrades_without_crashing(self, monkeypatch):
        import app.engines.sender_engine as sender_engine

        def broken_sender_init():
            raise sqlite3.OperationalError("sender db locked")

        monkeypatch.setattr(sender_engine, "init_db", broken_sender_init)
        status = init_databases()
        assert status["auth_db"]["status"] == "ok"
        assert status["sender_behavior_db"]["status"] == "degraded"


class TestSessionTokenHashingAndLifecycle:
    @pytest.fixture(autouse=True)
    def clean_auth_tables(self):
        init_auth_db()
        with sqlite3.connect(get_auth_db_path()) as conn:
            conn.execute("DELETE FROM sessions")
            conn.execute("DELETE FROM users")
            conn.commit()
        yield
        with sqlite3.connect(get_auth_db_path()) as conn:
            conn.execute("DELETE FROM sessions")
            conn.execute("DELETE FROM users")
            conn.commit()

    def test_session_token_is_stored_as_sha256_hash_not_plaintext(self):
        user = create_user(email="hashed_session@secureshield.ai", password="StrongPassword123!")
        raw_token = create_session(user["user_id"])
        assert raw_token.startswith("ss_token_")

        expected_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        assert hash_session_token(raw_token) == expected_hash

        with sqlite3.connect(get_auth_db_path()) as conn:
            rows = conn.execute("SELECT token FROM sessions WHERE user_id = ?", (user["user_id"],)).fetchall()
        assert len(rows) == 1
        stored_token = rows[0][0]
        assert stored_token == expected_hash
        assert stored_token != raw_token
        assert not stored_token.startswith("ss_token_")

        resolved = get_user_from_token(raw_token)
        assert resolved is not None
        assert resolved["user_id"] == user["user_id"]

    def test_expired_revoked_and_invalid_sessions_rejected(self):
        user = create_user(email="lifecycle@secureshield.ai", password="StrongPassword123!")

        # 1. Valid session
        valid_token = create_session(user["user_id"], duration_seconds=3600)
        assert get_user_from_token(valid_token) is not None

        # 2. Invalid / fabricated token
        assert get_user_from_token("ss_token_forged_invalid_value") is None
        assert get_user_from_token("") is None

        # 3. Revoked session (logout)
        assert invalidate_session(valid_token) is True
        assert get_user_from_token(valid_token) is None
        assert invalidate_session(valid_token) is False

        # 4. Expired session
        expired_token = create_session(user["user_id"], duration_seconds=3600)
        past_iso = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
        with sqlite3.connect(get_auth_db_path()) as conn:
            conn.execute(
                "UPDATE sessions SET expires_at = ? WHERE token = ?",
                (past_iso, hash_session_token(expired_token)),
            )
            conn.commit()
        assert get_user_from_token(expired_token) is None

    def test_legacy_plaintext_session_migrated_without_invalidating_user(self):
        user = create_user(email="legacy_migrated@secureshield.ai", password="StrongPassword123!")
        legacy_raw_token = "ss_token_legacy_plaintext_0001"
        future_iso = (datetime.now(timezone.utc) + timedelta(hours=12)).isoformat()
        now_iso = datetime.now(timezone.utc).isoformat()

        with sqlite3.connect(get_auth_db_path()) as conn:
            conn.execute(
                "INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
                (legacy_raw_token, user["user_id"], now_iso, future_iso),
            )
            conn.commit()

        # Migration runs on init_auth_db()
        init_auth_db()

        with sqlite3.connect(get_auth_db_path()) as conn:
            row = conn.execute("SELECT token FROM sessions WHERE user_id = ?", (user["user_id"],)).fetchone()
        assert row is not None
        assert row[0] == hash_session_token(legacy_raw_token)

        # User's existing session still authenticates seamlessly
        resolved = get_user_from_token(legacy_raw_token)
        assert resolved is not None
        assert resolved["user_id"] == user["user_id"]


class TestLivenessAndReadinessEndpoints:
    def test_liveness_and_readiness_endpoints(self):
        client = TestClient(app)

        live_res = client.get("/live")
        assert live_res.status_code == 200
        assert live_res.json()["status"] == "running"

        api_live_res = client.get("/api/live")
        assert api_live_res.status_code == 200
        assert api_live_res.json()["status"] == "running"

        ready_res = client.get("/ready")
        assert ready_res.status_code == 200
        body = ready_res.json()
        assert body["status"] in ("ready", "degraded")
        assert body["essential"]["auth_db"] == "ok"
        assert body["essential"]["feedback_db"] == "ok"
        assert body["essential"]["threat_feeds_db"] == "ok"

        api_ready_res = client.get("/api/ready")
        assert api_ready_res.status_code == 200

    def test_readiness_returns_503_when_essential_db_unavailable(self, monkeypatch):
        import main as main_mod
        monkeypatch.setattr(main_mod, "_check_sqlite_readiness", lambda path: (_ for _ in ()).throw(sqlite3.OperationalError("down")))
        client = TestClient(app)
        res = client.get("/ready")
        assert res.status_code == 503
        assert res.json()["status"] == "not_ready"

