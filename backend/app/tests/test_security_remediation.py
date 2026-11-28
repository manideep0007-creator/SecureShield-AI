import hashlib
import os
import sqlite3
import subprocess
import sys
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
import main as main_module
from main import app, init_databases


class TestProductionConfigAndApiKeySecurity:
    def test_production_rejects_missing_weak_or_known_insecure_api_keys(self, monkeypatch):
        monkeypatch.delenv("API_KEY", raising=False)
        for bad_key in [
            None,
            "",
            "   ",
            "short",
            "a" * 23,
            "secureshield_dev_secret_key_2026",
            "secureshield_render_prod_key_2026_x89a",
            "your_secureshield_api_key_here",
            "test-api-key",
            "changeme",
            "secret",
        ]:
            s = Settings(
                ENVIRONMENT="production",
                API_KEY=bad_key,
                GOOGLE_CLIENT_ID="valid-prod-client.apps.googleusercontent.com",
            )
            with pytest.raises(ValueError, match="API_KEY") as exc_info:
                s.validate_production_configuration()
            if bad_key and bad_key.strip() and bad_key.strip() != "secret":
                assert bad_key.strip() not in str(exc_info.value)

    def test_production_rejects_missing_or_placeholder_google_client_ids(self, monkeypatch):
        monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
        for bad_client_id in [
            None,
            "",
            "   ",
            "expected-client-id.apps.googleusercontent.com",
            "your_google_oauth_client_id_here.apps.googleusercontent.com",
            "your_google_client_id_here",
        ]:
            s = Settings(
                ENVIRONMENT="production",
                API_KEY="prod_strong_random_key_9f8e7d6c5b4a3210",
                GOOGLE_CLIENT_ID=bad_client_id,
            )
            with pytest.raises(ValueError, match="GOOGLE_CLIENT_ID") as exc_info:
                s.validate_production_configuration()
            if bad_client_id and bad_client_id.strip():
                assert bad_client_id.strip() not in str(exc_info.value)

    def test_production_requires_explicit_env_without_default_or_dotenv_fallback(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.delenv("API_KEY", raising=False)
        monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)

        # Even if Settings() is constructed without kwargs (picking up defaults or .env),
        # production validation must fail when process environment lacks explicit credentials.
        s = Settings(ENVIRONMENT="production")
        with pytest.raises(ValueError, match="API_KEY"):
            s.validate_production_configuration()

        monkeypatch.setenv("API_KEY", "prod_strong_random_key_9f8e7d6c5b4a3210")
        with pytest.raises(ValueError, match="GOOGLE_CLIENT_ID"):
            s.validate_production_configuration()

        monkeypatch.setenv("GOOGLE_CLIENT_ID", "valid-prod-client.apps.googleusercontent.com")
        s.validate_production_configuration()

    def test_production_accepts_strong_non_default_credentials_with_whitespace(self, monkeypatch):
        s = Settings(
            ENVIRONMENT="production",
            API_KEY="  prod_strong_random_key_9f8e7d6c5b4a3210  ",
            GOOGLE_CLIENT_ID="  valid-prod-client.apps.googleusercontent.com  ",
        )
        s.validate_production_configuration()

        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setenv("API_KEY", "  prod_strong_random_key_9f8e7d6c5b4a3210  ")
        assert verify_api_key_header("prod_strong_random_key_9f8e7d6c5b4a3210") is True
        assert verify_api_key_header("wrong_key_9f8e7d6c5b4a3210_abcdefgh") is False

    def test_development_configuration_continues_to_work(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "development")
        monkeypatch.delenv("API_KEY", raising=False)
        monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
        monkeypatch.setattr(settings, "ENVIRONMENT", "development")
        monkeypatch.setattr(settings, "API_KEY", "secureshield_dev_secret_key_2026")

        s = Settings(ENVIRONMENT="development")
        s.validate_production_configuration()
        assert verify_api_key_header("secureshield_dev_secret_key_2026") is True
        assert verify_api_key_header("wrong_dev_key") is False

    def test_verify_api_key_header_never_falls_back_in_production(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setenv("API_KEY", "")
        monkeypatch.setattr(settings, "ENVIRONMENT", "production")
        monkeypatch.setattr(settings, "API_KEY", "prod_should_not_be_used_from_settings_obj")

        assert verify_api_key_header("secureshield_dev_secret_key_2026") is False
        assert verify_api_key_header("secureshield_render_prod_key_2026_x89a") is False
        assert verify_api_key_header("prod_should_not_be_used_from_settings_obj") is False
        assert verify_api_key_header("") is False
        assert verify_api_key_header(None) is False

        strong = "prod_strong_random_key_9f8e7d6c5b4a3210"
        monkeypatch.setenv("API_KEY", strong)
        assert verify_api_key_header(strong) is True
        assert verify_api_key_header("incorrect_prod_key_9f8e7d6c5b4a3210") is False

    def test_render_startup_does_not_bypass_production_validation(self, monkeypatch):
        monkeypatch.setenv("RENDER", "true")
        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setenv("API_KEY", "secureshield_dev_secret_key_2026")
        monkeypatch.setenv("GOOGLE_CLIENT_ID", "valid-prod-client.apps.googleusercontent.com")
        with pytest.raises(ValueError, match="API_KEY"):
            with TestClient(app):
                pass


class TestDatabaseInitializationSecurity:
    def test_importing_main_does_not_initialize_databases(self, tmp_path):
        backend_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        env = os.environ.copy()
        env["ENVIRONMENT"] = "development"
        env["DATA_DIR"] = str(tmp_path)
        script = (
            "import os, main; "
            "assert main.database_status == {}; "
            "assert not hasattr(main.app.state, 'initialized'); "
            "data_files = os.listdir(os.environ['DATA_DIR']); "
            "assert data_files == [], f'Unexpected DB files created on import: {data_files}'"
        )
        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=backend_dir,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, f"stderr: {result.stderr}\nstdout: {result.stdout}"

    def test_lifespan_startup_initializes_databases_exactly_once(self, monkeypatch):
        call_count = 0
        original_init = main_module.init_databases

        def counted_init():
            nonlocal call_count
            call_count += 1
            return original_init()

        monkeypatch.setattr(main_module, "init_databases", counted_init)
        with TestClient(app) as client:
            assert call_count == 1
            assert app.state.initialized is True
            assert app.state.db_status["auth_db"]["initialized"] is True
            res = client.get("/ready")
            assert res.status_code == 200
            assert res.json()["initialized"] is True

    def test_invalid_production_config_prevents_database_initialization(self, monkeypatch):
        init_called = False

        def spy_init():
            nonlocal init_called
            init_called = True
            return {}

        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.delenv("API_KEY", raising=False)
        monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
        monkeypatch.setattr(main_module, "init_databases", spy_init)

        with pytest.raises(ValueError, match="API_KEY"):
            with TestClient(app):
                pass
        assert init_called is False

    def test_essential_db_failure_aborts_startup(self, monkeypatch):
        import app.database.auth_db as auth_db

        def broken_init():
            raise sqlite3.OperationalError("disk I/O error")

        monkeypatch.setattr(auth_db, "init_auth_db", broken_init)
        with pytest.raises(RuntimeError, match="auth_db"):
            init_databases()

        with pytest.raises(RuntimeError, match="auth_db"):
            with TestClient(app):
                pass

    def test_optional_db_failure_degrades_without_crashing(self, monkeypatch):
        import app.engines.sender_engine as sender_engine

        def broken_sender_init():
            raise sqlite3.OperationalError("sender db locked")

        monkeypatch.setattr(sender_engine, "init_db", broken_sender_init)
        status = init_databases()
        assert status["auth_db"]["status"] == "ok"
        assert status["sender_behavior_db"]["status"] == "degraded"

        with TestClient(app) as client:
            assert app.state.db_status["sender_behavior_db"]["status"] == "degraded"
            res = client.get("/live")
            assert res.status_code == 200

    def test_threat_store_lazy_initializes_on_clean_data_dir(self, tmp_path, monkeypatch):
        from app.intelligence.threat_feeds import ThreatFeedStore

        monkeypatch.setenv("DATA_DIR", str(tmp_path))
        store = ThreatFeedStore()
        # Construction must not create threat_feeds.db
        assert not os.path.exists(tmp_path / "threat_feeds.db")

        # First lookup lazily creates schema and baseline whitelist/hashes without OperationalError
        assert store.lookup_url("https://example.com/clean") is None
        assert store.is_whitelisted_domain("google.com") is True
        assert store.lookup_hash("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f") is not None
        assert os.path.exists(tmp_path / "threat_feeds.db")

    def test_threat_store_concurrent_first_lookups_same_instance(self, tmp_path, monkeypatch):
        import concurrent.futures
        from app.intelligence.threat_feeds import PRE_SEEDED_MALWARE_HASHES, TOP_WHITELIST_DOMAINS, ThreatFeedStore

        monkeypatch.setenv("DATA_DIR", str(tmp_path))
        store = ThreatFeedStore()
        eicar_sha = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

        def worker(idx: int):
            url_res = store.lookup_url(f"https://example-{idx}.com/path")
            hash_res = store.lookup_hash(eicar_sha)
            wl_res = store.is_whitelisted_domain("google.com")
            return url_res is None and hash_res is not None and wl_res is True

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(16)))
        assert all(results)
        stats = store.get_statistics()
        assert stats["malware_hashes_count"] == len(PRE_SEEDED_MALWARE_HASHES)
        assert stats["whitelisted_domains_count"] == len(TOP_WHITELIST_DOMAINS)

    def test_threat_store_concurrent_init_two_instances_same_db(self, tmp_path):
        import concurrent.futures
        from app.intelligence.threat_feeds import PRE_SEEDED_MALWARE_HASHES, TOP_WHITELIST_DOMAINS, ThreatFeedStore

        db_file = str(tmp_path / "shared_threat_feeds.db")
        store_a = ThreatFeedStore(db_path=db_file)
        store_b = ThreatFeedStore(db_path=db_file)
        eicar_sha = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

        barrier = concurrent.futures.ThreadPoolExecutor(max_workers=4)
        try:
            futs = [
                barrier.submit(store_a.lookup_hash, eicar_sha),
                barrier.submit(store_b.lookup_hash, eicar_sha),
                barrier.submit(store_a.is_whitelisted_domain, "google.com"),
                barrier.submit(store_b.is_whitelisted_domain, "google.com"),
            ]
            results = [f.result() for f in futs]
        finally:
            barrier.shutdown(wait=True)

        assert results[0] is not None and results[1] is not None
        assert results[2] is True and results[3] is True
        stats = store_a.get_statistics()
        assert stats["malware_hashes_count"] == len(PRE_SEEDED_MALWARE_HASHES)
        assert stats["whitelisted_domains_count"] == len(TOP_WHITELIST_DOMAINS)

    def test_threat_store_startup_does_not_repeat_init_on_lookups(self, tmp_path, monkeypatch):
        from app.intelligence.threat_feeds import threat_store

        monkeypatch.setenv("DATA_DIR", str(tmp_path))
        init_calls = 0
        original_init_db = threat_store.init_db

        def counted_init():
            nonlocal init_calls
            init_calls += 1
            return original_init_db()

        monkeypatch.setattr(threat_store, "init_db", counted_init)
        with TestClient(app):
            assert init_calls == 1
            threat_store.lookup_url("https://example.com")
            threat_store.is_whitelisted_domain("google.com")
            assert init_calls == 1


class TestRateLimiterInitializationSecurity:
    def test_importing_security_does_not_create_rate_limits_db(self, tmp_path):
        backend_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        env = os.environ.copy()
        env["ENVIRONMENT"] = "development"
        env["DATA_DIR"] = str(tmp_path)
        script = (
            "import os, app.api.security as sec; "
            "assert sec.rate_limiter._db_initialized is False; "
            "assert sec.auth_login_limiter._db_initialized is False; "
            "assert sec.auth_register_limiter._db_initialized is False; "
            "assert sec.general_api_limiter._db_initialized is False; "
            "assert os.listdir(os.environ['DATA_DIR']) == []"
        )
        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=backend_dir,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, f"stderr: {result.stderr}\nstdout: {result.stdout}"

    def test_valid_startup_initializes_rate_limiters(self):
        import app.api.security as sec

        with TestClient(app):
            assert sec.rate_limiter._db_initialized is True
            assert sec.auth_login_limiter._db_initialized is True
            assert sec.auth_register_limiter._db_initialized is True
            assert sec.general_api_limiter._db_initialized is True
            assert os.path.exists(sec.rate_limiter.db_path)

    def test_invalid_production_config_prevents_rate_limiter_initialization(self, monkeypatch):
        init_called = False

        def spy_init_limiters():
            nonlocal init_called
            init_called = True

        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.delenv("API_KEY", raising=False)
        monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
        monkeypatch.setattr(main_module, "init_rate_limiters", spy_init_limiters)

        with pytest.raises(ValueError, match="API_KEY"):
            with TestClient(app):
                pass
        assert init_called is False

    def test_auth_rate_limiting_works_after_startup(self):
        import app.api.security as sec

        sec.auth_login_limiter.reset()
        try:
            with TestClient(app) as client:
                for _ in range(10):
                    res = client.post(
                        "/api/auth/login",
                        json={"email": "nonexistent@secureshield.ai", "password": "wrong"},
                        headers={"X-Forwarded-For": "198.51.100.42"},
                    )
                    assert res.status_code != 429

                blocked = client.post(
                    "/api/auth/login",
                    json={"email": "nonexistent@secureshield.ai", "password": "wrong"},
                    headers={"X-Forwarded-For": "198.51.100.42"},
                )
                assert blocked.status_code == 429
                assert "Retry-After" in blocked.headers
        finally:
            sec.auth_login_limiter.reset()

    def test_init_failure_preserves_fail_closed_auth_behavior(self, monkeypatch):
        from app.api.security import SharedRateLimiter

        limiter = SharedRateLimiter(max_requests=5, window_seconds=60.0, db_name="broken_rl.db", fail_closed=True)
        monkeypatch.setattr(sqlite3, "connect", lambda *a, **kw: (_ for _ in ()).throw(sqlite3.OperationalError("disk error")))

        allowed, retry_after = limiter.check_and_record("auth:198.51.100.77")
        assert allowed is False
        assert retry_after == 60
        assert limiter._db_initialized is False

    def test_redis_init_failure_falls_back_to_sqlite_safely(self, tmp_path, monkeypatch):
        import types
        from app.api.security import SharedRateLimiter

        monkeypatch.setenv("DATA_DIR", str(tmp_path))
        monkeypatch.setattr(settings, "REDIS_URL", "redis://127.0.0.1:6399/0")
        fake_redis = types.SimpleNamespace(
            from_url=lambda *a, **kw: (_ for _ in ()).throw(ConnectionError("redis down"))
        )
        monkeypatch.setitem(sys.modules, "redis", fake_redis)

        limiter = SharedRateLimiter(max_requests=3, window_seconds=60.0, db_name="redis_init_fail.db", fail_closed=True)
        allowed, retry_after = limiter.check_and_record("auth:198.51.100.88")
        assert allowed is True
        assert retry_after == 0
        assert limiter._db_initialized is True
        assert limiter._redis_initialized is True
        assert limiter._redis_client is None
        assert limiter._redis_script is None

    def test_concurrent_lazy_initialization_is_safe(self, tmp_path, monkeypatch):
        import concurrent.futures
        from app.api.security import SharedRateLimiter

        monkeypatch.setenv("DATA_DIR", str(tmp_path))
        limiter = SharedRateLimiter(
            max_requests=20,
            window_seconds=60.0,
            db_name="concurrent_rate_limits.db",
            fail_closed=True,
        )

        def worker(idx: int) -> bool:
            allowed, _ = limiter.check_and_record(f"key:{idx}")
            return allowed

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(16)))
        assert all(results)
        assert limiter._db_initialized is True
        assert os.path.exists(tmp_path / "concurrent_rate_limits.db")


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
        with TestClient(app) as client:
            live_res = client.get("/live")
            assert live_res.status_code == 200
            assert live_res.json()["status"] == "running"

            api_live_res = client.get("/api/live")
            assert api_live_res.status_code == 200
            assert api_live_res.json()["status"] == "running"

            ready_res = client.get("/ready")
            assert ready_res.status_code == 200
            body = ready_res.json()
            assert body["initialized"] is True
            assert body["status"] in ("ready", "degraded")
            assert body["essential"]["auth_db"] == "ok"
            assert body["essential"]["feedback_db"] == "ok"
            assert body["essential"]["threat_feeds_db"] == "ok"

            api_ready_res = client.get("/api/ready")
            assert api_ready_res.status_code == 200

    def test_readiness_returns_503_when_essential_db_unavailable(self, monkeypatch):
        import main as main_mod
        monkeypatch.setattr(main_mod, "_check_sqlite_readiness", lambda path: (_ for _ in ()).throw(sqlite3.OperationalError("down")))
        with TestClient(app) as client:
            res = client.get("/ready")
            assert res.status_code == 503
            assert res.json()["status"] == "not_ready"

