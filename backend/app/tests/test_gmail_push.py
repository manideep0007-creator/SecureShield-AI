import base64
import hashlib
import json
import sqlite3
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from main import app
from app.api.gmail_push_routes import (
    FcmSendResult,
    _classify_fcm_error,
    process_pending_pubsub_retries,
    send_fcm_data_message,
)
from app.database.auth_db import (
    get_fcm_tokens_for_account_hash,
    get_pubsub_event,
    hash_gmail_account,
)


def _register_and_login(client: TestClient, email: str = "pushuser@example.com") -> str:
    reg = client.post(
        "/api/auth/register",
        json={"email": email, "password": "StrongPassword!123", "full_name": "Push User"},
    )
    if reg.status_code == 200:
        return reg.json()["token"]
    login = client.post("/api/auth/login", json={"email": email, "password": "StrongPassword!123"})
    return login.json()["token"]


def _b64url(payload: dict) -> str:
    raw = json.dumps(payload).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _set_push_env(monkeypatch, tmp_path):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("GMAIL_PUSH_ENABLED", "true")
    monkeypatch.setenv("GMAIL_PUBSUB_TOPIC", "projects/demo-proj/topics/gmail-inbox")
    monkeypatch.setenv("GMAIL_PUBSUB_SUBSCRIPTION", "projects/demo-proj/subscriptions/gmail-push-sub")
    monkeypatch.setenv("GMAIL_PUBSUB_AUDIENCE", "https://api.example.com/api/gmail/pubsub/push")
    monkeypatch.setenv("GMAIL_PUBSUB_SERVICE_ACCOUNT_EMAIL", "pubsub-push@demo-proj.iam.gserviceaccount.com")
    monkeypatch.setenv("FCM_PROJECT_ID", "demo-proj")
    monkeypatch.setenv("FCM_SERVICE_ACCOUNT_JSON", '{"client_email":"fcm@demo.iam","private_key":"k"}')
    monkeypatch.setenv("GMAIL_ACCOUNT_HMAC_SECRET", "test-hmac-pepper-secret-2026")


def test_gmail_push_status_unconfigured_by_default(monkeypatch, tmp_path):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    for var in (
        "GMAIL_PUBSUB_TOPIC",
        "GMAIL_PUBSUB_SUBSCRIPTION",
        "GMAIL_PUBSUB_AUDIENCE",
        "GMAIL_PUBSUB_SERVICE_ACCOUNT_EMAIL",
        "FCM_PROJECT_ID",
        "FCM_SERVICE_ACCOUNT_JSON",
    ):
        monkeypatch.delenv(var, raising=False)

    client = TestClient(app)
    token = _register_and_login(client, "status_user@example.com")
    resp = client.get("/api/gmail/push/status", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["pubsub_configured"] is False
    assert body["fcm_configured"] is False
    assert body["push_ready"] is False
    assert body["topic_name"] is None


def test_hmac_account_identifiers_stable_and_not_plain_sha256(monkeypatch, tmp_path):
    _set_push_env(monkeypatch, tmp_path)
    email = "User.Name@Gmail.com"
    hmac1 = hash_gmail_account("  user.name@gmail.com ")
    hmac2 = hash_gmail_account(email)
    plain_sha256 = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()
    assert hmac1 == hmac2
    assert len(hmac1) == 64
    assert hmac1 != plain_sha256


def test_gmail_push_register_rejects_unauthenticated_invalid_wrong_aud_and_impersonation(monkeypatch, tmp_path):
    _set_push_env(monkeypatch, tmp_path)
    client = TestClient(app)

    # Unauthenticated -> 401
    r_unauth = client.post(
        "/api/gmail/push/register",
        json={
            "google_id_token": "tok_1234567890",
            "gmail_profile_email": "victim@gmail.com",
            "fcm_token": "fcm_token_sample_12345",
        },
    )
    assert r_unauth.status_code == 401

    session_token = _register_and_login(client, "attacker@example.com")

    # Invalid Google ID token -> 403
    with patch(
        "app.api.gmail_push_routes.verify_google_id_token",
        new=AsyncMock(return_value=(False, "Google ID token signature rejected.", None, None, None)),
    ):
        r_invalid = client.post(
            "/api/gmail/push/register",
            headers={"Authorization": f"Bearer {session_token}"},
            json={
                "google_id_token": "invalid_token_12345",
                "gmail_profile_email": "attacker@gmail.com",
                "fcm_token": "fcm_token_sample_12345",
            },
        )
        assert r_invalid.status_code == 403

    # Wrong audience -> 403
    with patch(
        "app.api.gmail_push_routes.verify_google_id_token",
        new=AsyncMock(return_value=(False, "Google ID token audience does not match.", None, None, None)),
    ):
        r_aud = client.post(
            "/api/gmail/push/register",
            headers={"Authorization": f"Bearer {session_token}"},
            json={
                "google_id_token": "wrong_aud_token_12345",
                "gmail_profile_email": "attacker@gmail.com",
                "fcm_token": "fcm_token_sample_12345",
            },
        )
        assert r_aud.status_code == 403

    # Impersonation attempt (trying to register victim@gmail.com) -> 403
    with patch(
        "app.api.gmail_push_routes.verify_google_id_token",
        new=AsyncMock(return_value=(False, "Supplied email does not match verified Google token identity.", None, None, None)),
    ):
        r_imp = client.post(
            "/api/gmail/push/register",
            headers={"Authorization": f"Bearer {session_token}"},
            json={
                "google_id_token": "attacker_valid_token_12345",
                "gmail_profile_email": "victim@gmail.com",
                "fcm_token": "fcm_token_sample_12345",
            },
        )
        assert r_imp.status_code == 403


def test_token_rotation_and_fcm_normal_priority(monkeypatch, tmp_path):
    _set_push_env(monkeypatch, tmp_path)
    client = TestClient(app)
    session_token = _register_and_login(client, "rotate@example.com")
    gmail_addr = "rotate.user@gmail.com"

    with patch(
        "app.api.gmail_push_routes.verify_google_id_token",
        new=AsyncMock(return_value=(True, None, gmail_addr, "Rotate User", "sub-1")),
    ):
        r1 = client.post(
            "/api/gmail/push/register",
            headers={"Authorization": f"Bearer {session_token}"},
            json={
                "google_id_token": "valid_google_id_token_123",
                "gmail_profile_email": gmail_addr,
                "fcm_token": "fcm_token_old_11111",
            },
        )
        assert r1.status_code == 200
        account_id = r1.json()["account_id"]
        assert get_fcm_tokens_for_account_hash(account_id) == ["fcm_token_old_11111"]

        # Token rotation replaces previous token
        r2 = client.post(
            "/api/gmail/push/register",
            headers={"Authorization": f"Bearer {session_token}"},
            json={
                "google_id_token": "valid_google_id_token_123",
                "gmail_profile_email": gmail_addr,
                "fcm_token": "fcm_token_new_22222",
                "previous_fcm_token": "fcm_token_old_11111",
            },
        )
        assert r2.status_code == 200
        assert get_fcm_tokens_for_account_hash(account_id) == ["fcm_token_new_22222"]

    # Verify send_fcm_data_message uses normal priority (never high)
    captured_json = {}

    class _Resp:
        status_code = 200
        def json(self): return {"name": "projects/demo/messages/1"}

    class _Client:
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def post(self, url, headers=None, json=None):
            captured_json.update(json or {})
            return _Resp()

    import asyncio
    with (
        patch("app.api.gmail_push_routes._get_fcm_access_token", new=AsyncMock(return_value="access-tok")),
        patch("app.api.gmail_push_routes.httpx.AsyncClient", return_value=_Client()),
    ):
        res = asyncio.run(send_fcm_data_message("fcm_token_new_22222", {"type": "gmail_history_sync"}))
        assert res.ok is True
        assert captured_json["message"]["android"]["priority"] == "normal"


def test_fcm_error_classification_unregistered_vs_unrelated_invalid_argument():
    unreg = _classify_fcm_error(
        404,
        {"error": {"status": "NOT_FOUND", "details": [{"errorCode": "UNREGISTERED"}]}},
    )
    assert unreg.permanent_invalid_token is True

    invalid_tok_400 = _classify_fcm_error(
        400,
        {
            "error": {
                "status": "INVALID_ARGUMENT",
                "message": "The registration token is not a valid FCM registration token",
                "details": [{"fieldViolations": [{"field": "message.token", "description": "Invalid"}]}],
            }
        },
    )
    assert invalid_tok_400.permanent_invalid_token is True

    unrelated_400 = _classify_fcm_error(
        400,
        {
            "error": {
                "status": "INVALID_ARGUMENT",
                "message": "Invalid TTL value",
                "details": [{"fieldViolations": [{"field": "message.android.ttl", "description": "Bad TTL"}]}],
            }
        },
    )
    assert unrelated_400.permanent_invalid_token is False


def test_pubsub_durable_retry_unregistered_cleanup_and_db_failure(monkeypatch, tmp_path):
    _set_push_env(monkeypatch, tmp_path)
    client = TestClient(app)
    session_token = _register_and_login(client, "bob_push@example.com")
    gmail_addr = "bob.gmail@gmail.com"

    with patch(
        "app.api.gmail_push_routes.verify_google_id_token",
        new=AsyncMock(return_value=(True, None, gmail_addr, "Bob", "sub-bob")),
    ):
        reg = client.post(
            "/api/gmail/push/register",
            headers={"Authorization": f"Bearer {session_token}"},
            json={
                "google_id_token": "valid_google_id_token_bob",
                "gmail_profile_email": gmail_addr,
                "fcm_token": "bob_token_valid_12345",
            },
        )
        assert reg.status_code == 200
        account_id = reg.json()["account_id"]

    envelope = {
        "subscription": "projects/demo-proj/subscriptions/gmail-push-sub",
        "message": {
            "messageId": "pubsub-retry-001",
            "data": _b64url({"emailAddress": gmail_addr, "historyId": 10001}),
        },
    }

    # 1. Transient FCM failure -> 503 + durable RETRY_REQUIRED state
    with (
        patch("app.api.gmail_push_routes.verify_pubsub_oidc_token", new=AsyncMock(return_value=(True, "ok"))),
        patch(
            "app.api.gmail_push_routes.send_fcm_data_message",
            new=AsyncMock(return_value=FcmSendResult(ok=False, transient_error=True, status_code=503, error_code="UNAVAILABLE")),
        ),
    ):
        r_fail = client.post("/api/gmail/pubsub/push", headers={"Authorization": "Bearer ok"}, json=envelope)
        assert r_fail.status_code == 503
        ev = get_pubsub_event("pubsub-retry-001")
        assert ev is not None
        assert ev["status"] == "RETRY_REQUIRED"
        assert ev["attempts"] == 1

    # 2. Retry succeeds -> DISPATCHED
    with (
        patch("app.api.gmail_push_routes.verify_pubsub_oidc_token", new=AsyncMock(return_value=(True, "ok"))),
        patch(
            "app.api.gmail_push_routes.send_fcm_data_message",
            new=AsyncMock(return_value=FcmSendResult(ok=True, status_code=200)),
        ),
    ):
        r_ok = client.post("/api/gmail/pubsub/push", headers={"Authorization": "Bearer ok"}, json=envelope)
        assert r_ok.status_code == 200
        assert r_ok.json()["status"] == "accepted"
        assert get_pubsub_event("pubsub-retry-001")["status"] == "DISPATCHED"

        # 3. Duplicate Pub/Sub event -> duplicate_ignored
        r_dup = client.post("/api/gmail/pubsub/push", headers={"Authorization": "Bearer ok"}, json=envelope)
        assert r_dup.status_code == 200
        assert r_dup.json()["status"] == "duplicate_ignored"

    # 4. UNREGISTERED FCM token is deleted from gmail_push_devices
    envelope_unreg = {
        "subscription": "projects/demo-proj/subscriptions/gmail-push-sub",
        "message": {
            "messageId": "pubsub-unreg-002",
            "data": _b64url({"emailAddress": gmail_addr, "historyId": 10002}),
        },
    }
    with (
        patch("app.api.gmail_push_routes.verify_pubsub_oidc_token", new=AsyncMock(return_value=(True, "ok"))),
        patch(
            "app.api.gmail_push_routes.send_fcm_data_message",
            new=AsyncMock(return_value=FcmSendResult(ok=False, permanent_invalid_token=True, status_code=404, error_code="UNREGISTERED")),
        ),
    ):
        r_unreg = client.post("/api/gmail/pubsub/push", headers={"Authorization": "Bearer ok"}, json=envelope_unreg)
        assert r_unreg.status_code == 200
        assert get_fcm_tokens_for_account_hash(account_id) == []

    # 5. DB persistence failure must NOT return 200
    envelope_db_err = {
        "subscription": "projects/demo-proj/subscriptions/gmail-push-sub",
        "message": {
            "messageId": "pubsub-dberr-003",
            "data": _b64url({"emailAddress": gmail_addr, "historyId": 10003}),
        },
    }
    with (
        patch("app.api.gmail_push_routes.verify_pubsub_oidc_token", new=AsyncMock(return_value=(True, "ok"))),
        patch("app.api.gmail_push_routes.begin_pubsub_event", side_effect=sqlite3.OperationalError("disk full")),
    ):
        r_db = client.post("/api/gmail/pubsub/push", headers={"Authorization": "Bearer ok"}, json=envelope_db_err)
        assert r_db.status_code == 503


def test_production_startup_validation_for_gmail_push_and_hmac(monkeypatch):
    from app.config.config import Settings
    import pytest

    base_kwargs = {
        "ENVIRONMENT": "production",
        "API_KEY": "prod_strong_api_key_at_least_24_chars",
        "GOOGLE_CLIENT_ID": "prod-client-id.apps.googleusercontent.com",
    }

    # 1. Push disabled without push credentials -> valid
    s_disabled = Settings(**base_kwargs, GMAIL_PUSH_ENABLED=False)
    s_disabled.validate_production_configuration()

    # 2. Push enabled with missing HMAC secret -> raises ValueError
    s_no_hmac = Settings(
        **base_kwargs,
        GMAIL_PUSH_ENABLED=True,
        GMAIL_PUBSUB_TOPIC="projects/p/topics/t",
        GMAIL_PUBSUB_SUBSCRIPTION="projects/p/subscriptions/s",
        GMAIL_PUBSUB_AUDIENCE="https://api.example.com/api/gmail/pubsub/push",
        GMAIL_PUBSUB_SERVICE_ACCOUNT_EMAIL="sa@p.iam.gserviceaccount.com",
        FCM_PROJECT_ID="p",
        FCM_SERVICE_ACCOUNT_JSON='{"client_email":"a","private_key":"b"}',
    )
    with pytest.raises(ValueError, match="GMAIL_ACCOUNT_HMAC_SECRET"):
        s_no_hmac.validate_production_configuration()

    # 3. Push enabled with weak/placeholder HMAC secret -> raises ValueError
    s_weak_hmac = Settings(
        **base_kwargs,
        GMAIL_PUSH_ENABLED=True,
        GMAIL_ACCOUNT_HMAC_SECRET="changeme",
        GMAIL_PUBSUB_TOPIC="projects/p/topics/t",
        GMAIL_PUBSUB_SUBSCRIPTION="projects/p/subscriptions/s",
        GMAIL_PUBSUB_AUDIENCE="https://api.example.com/api/gmail/pubsub/push",
        GMAIL_PUBSUB_SERVICE_ACCOUNT_EMAIL="sa@p.iam.gserviceaccount.com",
        FCM_PROJECT_ID="p",
        FCM_SERVICE_ACCOUNT_JSON='{"client_email":"a","private_key":"b"}',
    )
    with pytest.raises(ValueError, match="GMAIL_ACCOUNT_HMAC_SECRET"):
        s_weak_hmac.validate_production_configuration()

    # 4. Push enabled with missing Pub/Sub settings -> raises ValueError
    s_no_pubsub = Settings(
        **base_kwargs,
        GMAIL_PUSH_ENABLED=True,
        GMAIL_ACCOUNT_HMAC_SECRET="x" * 40,
        FCM_PROJECT_ID="p",
        FCM_SERVICE_ACCOUNT_JSON='{"client_email":"a","private_key":"b"}',
    )
    with pytest.raises(ValueError, match="GMAIL_PUBSUB_TOPIC"):
        s_no_pubsub.validate_production_configuration()

    # 5. Push enabled with complete configuration -> valid
    s_complete = Settings(
        **base_kwargs,
        GMAIL_PUSH_ENABLED=True,
        GMAIL_ACCOUNT_HMAC_SECRET="y" * 40,
        GMAIL_PUBSUB_TOPIC="projects/p/topics/t",
        GMAIL_PUBSUB_SUBSCRIPTION="projects/p/subscriptions/s",
        GMAIL_PUBSUB_AUDIENCE="https://api.example.com/api/gmail/pubsub/push",
        GMAIL_PUBSUB_SERVICE_ACCOUNT_EMAIL="sa@p.iam.gserviceaccount.com",
        FCM_PROJECT_ID="p",
        FCM_SERVICE_ACCOUNT_JSON='{"client_email":"a","private_key":"b"}',
    )
    s_complete.validate_production_configuration()


def test_concurrent_worker_claiming_restart_recovery_and_lifespan_retry(monkeypatch, tmp_path):
    import asyncio
    from app.database.auth_db import (
        CLAIM_LEASE_SECONDS,
        begin_pubsub_event,
        claim_due_pubsub_events,
        register_gmail_push_device,
        update_pubsub_event_state,
    )

    _set_push_env(monkeypatch, tmp_path)
    client = TestClient(app)
    _register_and_login(client, "worker@example.com")
    # Create user row & register device
    from app.database.auth_db import get_auth_db_path, get_db_connection
    with get_db_connection(get_auth_db_path()) as conn:
        uid = conn.execute("SELECT user_id FROM users WHERE email = ?", ("worker@example.com",)).fetchone()[0]
    acc_id = hash_gmail_account("worker.gmail@gmail.com")
    register_gmail_push_device(uid, acc_id, "worker_fcm_tok_12345")

    # Simulate an event left in RETRY_REQUIRED before restart
    assert begin_pubsub_event("evt-restart-1", acc_id, 500, worker_id="old-worker", now_ts=1000.0) == "PROCESS"
    update_pubsub_event_state("evt-restart-1", status="RETRY_REQUIRED", attempts=1, next_retry_at=1005.0)

    # Concurrent worker claiming: worker-1 claims it, worker-2 gets nothing
    claimed_1 = claim_due_pubsub_events("worker-1", now_ts=1010.0)
    claimed_2 = claim_due_pubsub_events("worker-2", now_ts=1010.0)
    assert [c["message_id"] for c in claimed_1] == ["evt-restart-1"]
    assert claimed_2 == []

    # If worker-1 crashes, after CLAIM_LEASE_SECONDS worker-2 recovers it
    recovered = claim_due_pubsub_events("worker-2", now_ts=1010.0 + CLAIM_LEASE_SECONDS + 1.0)
    assert [c["message_id"] for c in recovered] == ["evt-restart-1"]

    # Reset to due RETRY_REQUIRED and run process_pending_pubsub_retries()
    update_pubsub_event_state("evt-restart-1", status="RETRY_REQUIRED", attempts=1, next_retry_at=0.0)
    with patch(
        "app.api.gmail_push_routes.send_fcm_data_message",
        new=AsyncMock(return_value=FcmSendResult(ok=True, status_code=200)),
    ):
        count = asyncio.run(process_pending_pubsub_retries(worker_id="recovery-worker"))
        assert count == 1
        assert get_pubsub_event("evt-restart-1")["status"] == "DISPATCHED"

    # Verify FastAPI lifespan starts and cleanly cancels retry loop when enabled
    monkeypatch.setenv("ENABLE_TEST_GMAIL_RETRY_LOOP", "1")
    with patch("main.process_pending_pubsub_retries", new=AsyncMock(return_value=0)) as mock_retry:
        with TestClient(app):
            pass
        assert mock_retry.call_count >= 1


def test_legacy_sha256_device_migration_is_idempotent(monkeypatch, tmp_path):
    _set_push_env(monkeypatch, tmp_path)
    from app.database.auth_db import get_auth_db_path, get_db_connection, init_auth_db, register_gmail_push_device

    init_auth_db()
    with get_db_connection(get_auth_db_path()) as conn:
        conn.execute(
            "INSERT INTO users (user_id, email, full_name, provider, db_file, created_at, last_login_at) VALUES (?, ?, ?, 'local', 'u.db', 't', 't')",
            ("u-mig", "mig@example.com", "Mig User"),
        )
        # Simulate pre-migration DB state: remove migration record and insert legacy SHA-256 device row
        conn.execute("DELETE FROM schema_migrations WHERE migration_id = ?", ("2026_12_02_purge_legacy_sha256_gmail_push_devices",))
        legacy_sha = hashlib.sha256(b"mig@gmail.com").hexdigest()
        conn.execute(
            "INSERT INTO gmail_push_devices (user_id, account_hash, fcm_token, watch_expiration_ms, updated_at) VALUES (?, ?, ?, 0, 't')",
            ("u-mig", legacy_sha, "legacy_fcm_token_12345"),
        )

    # First init_auth_db() runs one-time migration and purges legacy SHA-256 row
    init_auth_db()
    assert get_fcm_tokens_for_account_hash(legacy_sha) == []

    # Register new HMAC row; repeated init_auth_db() must preserve it (idempotent)
    new_hmac = hash_gmail_account("mig@gmail.com")
    register_gmail_push_device("u-mig", new_hmac, "new_fcm_token_67890")
    init_auth_db()
    assert get_fcm_tokens_for_account_hash(new_hmac) == ["new_fcm_token_67890"]
