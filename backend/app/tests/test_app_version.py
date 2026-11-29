"""Tests for GET /api/app/version release-gating and metadata contract."""

from fastapi.testclient import TestClient

from main import app


def _client_with_key(monkeypatch) -> tuple[TestClient, dict]:
    monkeypatch.setenv("API_KEY", "test-api-key")
    return TestClient(app), {"X-API-Key": "test-api-key"}


def test_app_version_does_not_advertise_unavailable_release(monkeypatch):
    monkeypatch.delenv("APP_APK_DOWNLOAD_URL", raising=False)
    monkeypatch.delenv("APP_APK_SHA256", raising=False)

    client, headers = _client_with_key(monkeypatch)
    resp = client.get("/api/app/version", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["release_available"] is False
    assert data["latest_version_code"] is None
    assert data["apk_download_url"] is None
    assert data["apk_sha256"] is None


def test_app_version_rejects_non_https_or_invalid_sha(monkeypatch):
    monkeypatch.setenv("APP_APK_DOWNLOAD_URL", "http://insecure.example.com/app.apk")
    monkeypatch.setenv("APP_APK_SHA256", "a" * 64)

    client, headers = _client_with_key(monkeypatch)
    resp = client.get("/api/app/version", headers=headers)
    assert resp.status_code == 200
    assert resp.json()["release_available"] is False

    monkeypatch.setenv("APP_APK_DOWNLOAD_URL", "https://releases.example.com/app.apk")
    monkeypatch.setenv("APP_APK_SHA256", "not-valid-sha")
    resp2 = client.get("/api/app/version", headers=headers)
    assert resp2.status_code == 200
    assert resp2.json()["release_available"] is False


def test_app_version_advertises_valid_https_release(monkeypatch):
    monkeypatch.setenv("APP_LATEST_VERSION_CODE", "6")
    monkeypatch.setenv("APP_LATEST_VERSION_NAME", "1.0.6")
    monkeypatch.setenv("APP_APK_DOWNLOAD_URL", "https://releases.example.com/secureshield-1.0.6.apk")
    monkeypatch.setenv("APP_APK_SHA256", "b" * 64)

    client, headers = _client_with_key(monkeypatch)
    resp = client.get("/api/app/version", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["release_available"] is True
    assert data["latest_version_code"] == 6
    assert data["latest_version_name"] == "1.0.6"
    assert data["apk_download_url"] == "https://releases.example.com/secureshield-1.0.6.apk"
    assert data["apk_sha256"] == "b" * 64


def test_app_version_public_without_exposing_protected_routes(monkeypatch):
    monkeypatch.setenv("API_KEY", "test-api-key")
    monkeypatch.setenv("APP_LATEST_VERSION_CODE", "7")
    monkeypatch.setenv("APP_LATEST_VERSION_NAME", "1.0.7")
    monkeypatch.setenv("APP_APK_DOWNLOAD_URL", "https://releases.example.com/secureshield-1.0.7.apk")
    monkeypatch.setenv("APP_APK_SHA256", "c" * 64)

    client = TestClient(app)
    resp = client.get("/api/app/version")
    assert resp.status_code == 200
    assert resp.json()["release_available"] is True
    assert resp.json()["latest_version_code"] == 7

    # Protected routes must still require authentication
    scan_resp = client.post("/api/scan", json={"text": "hello"})
    assert scan_resp.status_code == 401
