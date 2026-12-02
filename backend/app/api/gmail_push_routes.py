import base64
import binascii
from dataclasses import dataclass
import json
import logging
import os
import re
import sqlite3
import time
from typing import Any

import httpx
import jwt
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from app.api.auth_routes import verify_google_id_token
from app.config.config import settings
from app.database.auth_db import (
    begin_pubsub_event,
    claim_due_pubsub_events,
    delete_fcm_token,
    get_fcm_tokens_for_account_hash,
    hash_gmail_account,
    register_gmail_push_device,
    unregister_gmail_push_device,
    update_pubsub_event_state,
)

logger = logging.getLogger(__name__)
gmail_push_router = APIRouter(prefix="/api/gmail/push", tags=["Gmail Push"])
gmail_pubsub_router = APIRouter(prefix="/api/gmail/pubsub", tags=["Gmail PubSub"])

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_FCM_SCOPE = "https://www.googleapis.com/auth/firebase.messaging"
_GOOGLE_OAUTH_TOKEN_URL = "https://oauth2.googleapis.com/token"
_GOOGLE_TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"
MAX_FCM_RETRIES = 3

_fcm_access_token_cache: dict[str, Any] = {"token": None, "expires_at": 0.0}


@dataclass(frozen=True)
class FcmSendResult:
    ok: bool
    permanent_invalid_token: bool = False
    transient_error: bool = False
    status_code: int | None = None
    error_code: str | None = None


class GmailPushRegisterRequest(BaseModel):
    google_id_token: str = Field(..., min_length=10, max_length=8192)
    gmail_profile_email: str = Field(..., min_length=3, max_length=320)
    fcm_token: str = Field(..., min_length=10, max_length=4096)
    previous_fcm_token: str | None = Field(default=None, max_length=4096)
    watch_expiration_ms: int = Field(default=0, ge=0)
    history_id: str | None = Field(default=None, max_length=64)


class GmailPushUnregisterRequest(BaseModel):
    account_id: str | None = Field(default=None, min_length=64, max_length=64)
    fcm_token: str | None = Field(default=None, min_length=10, max_length=4096)


def _get_required_setup_steps() -> list[str]:
    steps: list[str] = []
    if not settings.is_gmail_pubsub_configured():
        steps.extend([
            "Configure GMAIL_PUBSUB_TOPIC (projects/<project>/topics/<topic>)",
            "Configure GMAIL_PUBSUB_SUBSCRIPTION (projects/<project>/subscriptions/<sub_name>)",
            "Configure GMAIL_PUBSUB_AUDIENCE and GMAIL_PUBSUB_SERVICE_ACCOUNT_EMAIL for OIDC verification",
        ])
    if not settings.is_fcm_configured():
        steps.extend([
            "Configure FCM_PROJECT_ID and FCM_SERVICE_ACCOUNT_JSON for Firebase Cloud Messaging HTTP v1",
            "Add android/app/google-services.json in the Android client",
        ])
    if settings.is_production() and not (os.getenv("GMAIL_ACCOUNT_HMAC_SECRET") or settings.GMAIL_ACCOUNT_HMAC_SECRET):
        steps.append("Configure GMAIL_ACCOUNT_HMAC_SECRET for keyed HMAC-SHA256 account identifiers")
    return steps


@gmail_push_router.get("/status")
def gmail_push_status():
    enabled = settings.is_gmail_push_enabled()
    pubsub_ok = settings.is_gmail_pubsub_configured()
    fcm_ok = settings.is_fcm_configured()
    push_ready = settings.is_gmail_push_ready()
    topic = (os.getenv("GMAIL_PUBSUB_TOPIC") or settings.GMAIL_PUBSUB_TOPIC or "").strip() or None
    return {
        "push_enabled": enabled,
        "pubsub_configured": pubsub_ok,
        "fcm_configured": fcm_ok,
        "push_ready": push_ready,
        "topic_name": topic if push_ready else None,
        "required_setup": _get_required_setup_steps(),
    }


@gmail_push_router.post("/register")
async def gmail_push_register(payload: GmailPushRegisterRequest, request: Request):
    user = getattr(request.state, "user", None)
    if not user:
        raise HTTPException(status_code=401, detail="Authenticated user session is required.")

    ok, err_msg, verified_email, _name, _sub = await verify_google_id_token(
        payload.google_id_token,
        expected_email=payload.gmail_profile_email,
    )
    if not ok or not verified_email:
        raise HTTPException(status_code=403, detail=err_msg or "Google identity verification failed.")

    account_id = hash_gmail_account(verified_email)
    register_gmail_push_device(
        user_id=user["user_id"],
        account_hash=account_id,
        fcm_token=payload.fcm_token,
        watch_expiration_ms=payload.watch_expiration_ms,
        last_history_id=payload.history_id,
        previous_fcm_token=payload.previous_fcm_token,
    )
    return {
        "status": "registered",
        "account_id": account_id,
        "push_ready": settings.is_gmail_push_ready(),
    }


@gmail_push_router.post("/unregister")
def gmail_push_unregister(payload: GmailPushUnregisterRequest, request: Request):
    user = getattr(request.state, "user", None)
    if not user:
        raise HTTPException(status_code=401, detail="Authenticated user session is required.")
    if payload.account_id and not _SHA256_RE.fullmatch(payload.account_id.strip().lower()):
        raise HTTPException(status_code=422, detail="Invalid account_id format.")
    removed = unregister_gmail_push_device(
        user_id=user["user_id"],
        account_hash=payload.account_id,
        fcm_token=payload.fcm_token,
    )
    return {"status": "unregistered", "removed": removed}


async def verify_pubsub_oidc_token(bearer_token: str) -> tuple[bool, str]:
    """
    Verifies a Google Cloud Pub/Sub push OIDC Bearer token against Google's tokeninfo
    endpoint and validates issuer, audience, service account email, email_verified, and exp.
    """
    if not bearer_token or not bearer_token.strip():
        return False, "Missing Pub/Sub OIDC Bearer token."

    expected_aud = (os.getenv("GMAIL_PUBSUB_AUDIENCE") or settings.GMAIL_PUBSUB_AUDIENCE or "").strip()
    expected_email = (os.getenv("GMAIL_PUBSUB_SERVICE_ACCOUNT_EMAIL") or settings.GMAIL_PUBSUB_SERVICE_ACCOUNT_EMAIL or "").strip().lower()
    if not expected_aud or not expected_email:
        return False, "Pub/Sub OIDC verifier is not configured on the server."

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(_GOOGLE_TOKENINFO_URL, params={"id_token": bearer_token.strip()})
        if resp.status_code != 200:
            return False, "Pub/Sub OIDC token rejected by Google."
        claims = resp.json()
    except Exception as exc:
        logger.warning("Pub/Sub OIDC verification error: %s", type(exc).__name__)
        return False, "Could not verify Pub/Sub OIDC token."

    if claims.get("iss") not in ("accounts.google.com", "https://accounts.google.com"):
        return False, "Invalid OIDC token issuer."
    if claims.get("aud") != expected_aud:
        return False, "OIDC token audience mismatch."
    if str(claims.get("email", "")).strip().lower() != expected_email:
        return False, "OIDC token service account mismatch."
    if str(claims.get("email_verified", "")).lower() != "true":
        return False, "OIDC service account email is not verified."
    try:
        exp = int(claims.get("exp", 0))
    except (TypeError, ValueError):
        return False, "Invalid OIDC exp claim."
    if exp <= int(time.time()):
        return False, "Pub/Sub OIDC token has expired."

    return True, "ok"


def _load_fcm_service_account() -> dict[str, Any] | None:
    raw = (os.getenv("FCM_SERVICE_ACCOUNT_JSON") or settings.FCM_SERVICE_ACCOUNT_JSON or "").strip()
    if not raw:
        return None
    if raw.startswith("{"):
        return json.loads(raw)
    if os.path.isfile(raw):
        with open(raw, "r", encoding="utf-8") as fh:
            return json.load(fh)
    return None


async def _get_fcm_access_token() -> str | None:
    now = time.time()
    if _fcm_access_token_cache["token"] and _fcm_access_token_cache["expires_at"] > now + 60:
        return _fcm_access_token_cache["token"]

    sa = _load_fcm_service_account()
    if not sa or not sa.get("client_email") or not sa.get("private_key"):
        return None

    iat = int(now)
    assertion = jwt.encode(
        {
            "iss": sa["client_email"],
            "scope": _FCM_SCOPE,
            "aud": sa.get("token_uri") or _GOOGLE_OAUTH_TOKEN_URL,
            "iat": iat,
            "exp": iat + 3600,
        },
        sa["private_key"],
        algorithm="RS256",
    )
    async with httpx.AsyncClient(timeout=8.0) as client:
        resp = await client.post(
            sa.get("token_uri") or _GOOGLE_OAUTH_TOKEN_URL,
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": assertion,
            },
        )
    if resp.status_code != 200:
        logger.warning("Failed to obtain FCM OAuth2 access token: HTTP %s", resp.status_code)
        return None
    body = resp.json()
    token = body.get("access_token")
    expires_in = int(body.get("expires_in", 3600))
    if token:
        _fcm_access_token_cache["token"] = token
        _fcm_access_token_cache["expires_at"] = now + expires_in
    return token


def _classify_fcm_error(status_code: int, body: dict[str, Any] | None) -> FcmSendResult:
    err = (body or {}).get("error") if isinstance(body, dict) else None
    err_status = str(err.get("status") or "").upper() if isinstance(err, dict) else ""
    err_message = str(err.get("message") or "").lower() if isinstance(err, dict) else ""
    details = err.get("details") if isinstance(err, dict) and isinstance(err.get("details"), list) else []

    fcm_error_code = None
    token_field_flagged = False
    for detail in details:
        if not isinstance(detail, dict):
            continue
        if detail.get("errorCode"):
            fcm_error_code = str(detail["errorCode"]).upper()
        field_violations = detail.get("fieldViolations")
        if isinstance(field_violations, list):
            for fv in field_violations:
                if isinstance(fv, dict) and str(fv.get("field") or "") in ("message.token", "token"):
                    token_field_flagged = True

    if status_code == 404 and (err_status in ("NOT_FOUND", "UNREGISTERED", "") or fcm_error_code == "UNREGISTERED"):
        return FcmSendResult(
            ok=False,
            permanent_invalid_token=True,
            status_code=status_code,
            error_code=fcm_error_code or "UNREGISTERED",
        )

    if status_code == 400 and (
        fcm_error_code == "UNREGISTERED"
        or token_field_flagged
        or ("registration token" in err_message and ("not a valid" in err_message or "invalid" in err_message))
    ):
        return FcmSendResult(
            ok=False,
            permanent_invalid_token=True,
            status_code=status_code,
            error_code=fcm_error_code or "INVALID_TOKEN",
        )

    is_transient = status_code >= 500 or status_code == 429
    return FcmSendResult(
        ok=False,
        permanent_invalid_token=False,
        transient_error=is_transient,
        status_code=status_code,
        error_code=fcm_error_code or err_status or f"HTTP_{status_code}",
    )


async def send_fcm_data_message(fcm_token: str, data_payload: dict[str, str]) -> FcmSendResult:
    """
    Sends a normal-priority, data-only FCM v1 message containing only routing metadata
    (event_id, account_id, history_id) — never email subjects, bodies, or credentials.
    """
    project_id = (os.getenv("FCM_PROJECT_ID") or settings.FCM_PROJECT_ID or "").strip()
    if not project_id:
        return FcmSendResult(ok=False, transient_error=True, error_code="FCM_NOT_CONFIGURED")
    access_token = await _get_fcm_access_token()
    if not access_token:
        return FcmSendResult(ok=False, transient_error=True, error_code="FCM_AUTH_UNAVAILABLE")

    url = f"https://fcm.googleapis.com/v1/projects/{project_id}/messages:send"
    body = {
        "message": {
            "token": fcm_token,
            "data": {k: str(v) for k, v in data_payload.items()},
            "android": {"priority": "normal"},
        }
    }
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(
                url,
                headers={"Authorization": f"Bearer {access_token}"},
                json=body,
            )
    except Exception as exc:
        logger.warning("FCM HTTP request failed: %s", type(exc).__name__)
        return FcmSendResult(ok=False, transient_error=True, error_code=type(exc).__name__)

    if resp.status_code == 200:
        return FcmSendResult(ok=True, status_code=200)

    parsed_body = None
    try:
        parsed_body = resp.json()
    except Exception:
        parsed_body = None
    return _classify_fcm_error(resp.status_code, parsed_body)


def _decode_pubsub_data(data_b64: str) -> dict[str, Any]:
    padded = data_b64.strip() + ("=" * ((-len(data_b64.strip())) % 4))
    raw_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
    return json.loads(raw_bytes.decode("utf-8"))


async def _dispatch_event_to_devices(message_id: str, account_id: str, history_id: int, attempts: int = 0) -> tuple[str, int]:
    """
    Dispatches a durably persisted event to registered devices and updates its state.
    Returns (outcome_status, devices_notified).
    """
    tokens = get_fcm_tokens_for_account_hash(account_id)
    if not tokens:
        update_pubsub_event_state(message_id, status="NO_DEVICES", attempts=attempts)
        return "NO_DEVICES", 0

    if not settings.is_fcm_configured():
        update_pubsub_event_state(message_id, status="FAILED", attempts=attempts, last_error="FCM_NOT_CONFIGURED")
        return "FAILED", 0

    dispatched = 0
    transient_failures = 0
    last_err: str | None = None

    for token in tokens:
        res = await send_fcm_data_message(
            token,
            {
                "type": "gmail_history_sync",
                "event_id": message_id,
                "account_id": account_id,
                "history_id": str(history_id),
            },
        )
        if res.ok:
            dispatched += 1
        elif res.permanent_invalid_token:
            delete_fcm_token(token)
        else:
            transient_failures += 1
            last_err = res.error_code or "FCM_DISPATCH_FAILED"

    if dispatched > 0:
        update_pubsub_event_state(message_id, status="DISPATCHED", attempts=attempts + 1)
        return "DISPATCHED", dispatched

    # All registered tokens were permanently invalid (deleted) and no transient errors remain
    if transient_failures == 0:
        update_pubsub_event_state(message_id, status="NO_DEVICES", attempts=attempts + 1)
        return "NO_DEVICES", 0

    next_attempts = attempts + 1
    if next_attempts >= MAX_FCM_RETRIES:
        update_pubsub_event_state(
            message_id,
            status="FAILED",
            attempts=next_attempts,
            last_error=last_err,
        )
        return "FAILED", 0

    backoff_sec = min(60, 2 * (2 ** next_attempts))
    update_pubsub_event_state(
        message_id,
        status="RETRY_REQUIRED",
        attempts=next_attempts,
        next_retry_at=time.time() + backoff_sec,
        last_error=last_err,
    )
    return "RETRY_REQUIRED", 0


async def process_pending_pubsub_retries(worker_id: str | None = None) -> int:
    """
    Atomically claims and processes due PENDING, RETRY_REQUIRED, or lease-expired
    PROCESSING Pub/Sub events so concurrent workers cannot double-dispatch.
    """
    effective_worker = worker_id or f"worker-{os.getpid()}"
    events = claim_due_pubsub_events(worker_id=effective_worker)
    processed = 0
    for ev in events:
        outcome, dispatched = await _dispatch_event_to_devices(
            message_id=ev["message_id"],
            account_id=ev["account_hash"],
            history_id=int(ev["history_id"]),
            attempts=int(ev.get("attempts") or 0),
        )
        logger.info(
            "Gmail push retry event_id=%s worker=%s outcome=%s devices_notified=%s",
            ev["message_id"],
            effective_worker,
            outcome,
            dispatched,
        )
        processed += 1
    return processed


@gmail_pubsub_router.post("/push")
async def gmail_pubsub_push(request: Request):
    if not settings.is_gmail_pubsub_configured():
        raise HTTPException(status_code=503, detail="Gmail Pub/Sub push is not configured.")

    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer OIDC token.")
    oidc_token = auth_header[7:].strip()
    ok, reason = await verify_pubsub_oidc_token(oidc_token)
    if not ok:
        raise HTTPException(status_code=403, detail=reason)

    try:
        envelope = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Malformed Pub/Sub JSON envelope.") from exc

    expected_sub = (os.getenv("GMAIL_PUBSUB_SUBSCRIPTION") or settings.GMAIL_PUBSUB_SUBSCRIPTION or "").strip()
    subscription = str(envelope.get("subscription") or "").strip()
    if not subscription or subscription != expected_sub:
        raise HTTPException(status_code=403, detail="Invalid Pub/Sub subscription.")

    msg = envelope.get("message")
    if not isinstance(msg, dict):
        raise HTTPException(status_code=400, detail="Missing Pub/Sub message object.")
    message_id = str(msg.get("messageId") or msg.get("message_id") or "").strip()
    data_b64 = msg.get("data")
    if not message_id or not isinstance(data_b64, str) or not data_b64.strip():
        raise HTTPException(status_code=400, detail="Missing Pub/Sub messageId or data.")

    try:
        decoded = _decode_pubsub_data(data_b64)
        email_address = str(decoded.get("emailAddress") or "").strip()
        history_id = int(decoded.get("historyId"))
    except (binascii.Error, ValueError, TypeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Malformed Base64URL Gmail notification payload.") from exc

    if not email_address or "@" not in email_address or history_id <= 0:
        raise HTTPException(status_code=400, detail="Invalid Gmail notification fields.")

    account_id = hash_gmail_account(email_address)

    try:
        decision = begin_pubsub_event(message_id=message_id, account_hash=account_id, history_id=history_id)
    except (sqlite3.Error, OSError) as exc:
        logger.error("Failed to durably persist Pub/Sub event: %s", type(exc).__name__)
        raise HTTPException(status_code=503, detail="Event persistence unavailable.") from exc

    if decision in ("DUPLICATE_IGNORED", "STALE_HISTORY"):
        return {"status": "duplicate_ignored", "message_id": message_id}

    from app.database.auth_db import get_pubsub_event
    ev_row = get_pubsub_event(message_id)
    current_attempts = int((ev_row or {}).get("attempts") or 0)

    outcome, dispatched = await _dispatch_event_to_devices(
        message_id=message_id,
        account_id=account_id,
        history_id=history_id,
        attempts=current_attempts,
    )
    logger.info(
        "Gmail Pub/Sub event_id=%s outcome=%s devices_notified=%s",
        message_id,
        outcome,
        dispatched,
    )

    if outcome == "RETRY_REQUIRED":
        raise HTTPException(status_code=503, detail="Transient FCM dispatch failure; retry scheduled.")

    return {
        "status": "accepted" if outcome == "DISPATCHED" else outcome.lower(),
        "message_id": message_id,
        "devices_notified": dispatched,
    }
