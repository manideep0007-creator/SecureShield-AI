import asyncio
from contextlib import asynccontextmanager
import logging
import os
import sys
import uvicorn
from fastapi import FastAPI, Request
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from app.api.routes import router
from app.api.auth_routes import auth_router
from app.api.gmail_push_routes import gmail_push_router, gmail_pubsub_router, process_pending_pubsub_retries
from app.api.security import SecurityAndRateLimitMiddleware, init_rate_limiters
from app.config.config import settings
from app.intelligence.threat_feeds import threat_store

logger = logging.getLogger(__name__)


async def run_threat_feed_sync_loop(interval_seconds: float = 6 * 3600):
    """
    Run threat_store.sync_live_feeds() automatically when the backend starts
    (in the background, non-blocking, failures logged and not fatal) and again every 6 hours.
    """
    while True:
        try:
            logger.info("Starting background threat intelligence feed sync...")
            result = await threat_store.sync_live_feeds()
            logger.info("Background threat intelligence feed sync completed: %s", result)
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.warning("Background threat feed sync failed non-fatally: %s", exc)

        try:
            await asyncio.sleep(interval_seconds)
        except asyncio.CancelledError:
            break


async def run_gmail_push_retry_loop(interval_seconds: float = 30.0):
    """
    Periodically claims and retries due PENDING / RETRY_REQUIRED Pub/Sub events
    across restarts and transient FCM failures.
    """
    worker_id = f"pid-{os.getpid()}"
    while True:
        try:
            await process_pending_pubsub_retries(worker_id=worker_id)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Gmail push retry cycle failed non-fatally: error_type=%s", type(exc).__name__)

        try:
            await asyncio.sleep(interval_seconds)
        except asyncio.CancelledError:
            break


database_status: dict[str, dict[str, str | bool]] = {}


def init_databases() -> dict[str, dict[str, str | bool]]:
    """
    Ensure database directories and tables are initialized cleanly on startup.
    Essential databases (auth, feedback, threat_feeds) fail startup on error.
    Optional databases (sender_behavior) log degradation without crashing startup.
    """
    from app.database.feedback import init_db as init_feedback_db
    from app.engines.sender_engine import init_db as init_sender_db
    from app.intelligence.threat_feeds import init_threat_db
    from app.database.auth_db import init_auth_db

    essential_dbs = [
        ("auth_db", init_auth_db),
        ("feedback_db", init_feedback_db),
        ("threat_feeds_db", init_threat_db),
    ]
    optional_dbs = [
        ("sender_behavior_db", init_sender_db),
    ]

    status: dict[str, dict[str, str | bool]] = {}

    for db_name, init_fn in essential_dbs:
        try:
            init_fn()
            status[db_name] = {"initialized": True, "essential": True, "status": "ok"}
            logger.info("Essential database initialized: db=%s", db_name)
        except Exception as exc:
            status[db_name] = {"initialized": False, "essential": True, "status": "error"}
            logger.critical(
                "Essential database initialization failed: db=%s error_type=%s error=%s",
                db_name,
                type(exc).__name__,
                exc,
            )
            database_status.clear()
            database_status.update(status)
            raise RuntimeError(f"Essential database '{db_name}' failed to initialize") from exc

    for db_name, init_fn in optional_dbs:
        try:
            init_fn()
            status[db_name] = {"initialized": True, "essential": False, "status": "ok"}
            logger.info("Optional database initialized: db=%s", db_name)
        except Exception as exc:
            status[db_name] = {"initialized": False, "essential": False, "status": "degraded"}
            logger.warning(
                "Optional database initialization degraded: db=%s error_type=%s error=%s",
                db_name,
                type(exc).__name__,
                exc,
            )

    database_status.clear()
    database_status.update(status)
    return status


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        settings.validate_production_configuration()
    except ValueError as val_err:
        logger.critical("Startup aborted due to invalid production configuration: %s", val_err)
        raise

    app.state.db_status = init_databases()
    init_rate_limiters()
    app.state.initialized = True

    # In automated tests, skip live external network sync unless explicitly enabled
    is_testing = "pytest" in sys.modules or os.getenv("PYTEST_CURRENT_TEST") is not None or os.getenv("TESTING") == "1"
    sync_task = None
    gmail_retry_task = None
    if not is_testing or os.getenv("ENABLE_TEST_BACKGROUND_SYNC") == "1":
        sync_task = asyncio.create_task(run_threat_feed_sync_loop())
    if settings.is_gmail_push_enabled() and (not is_testing or os.getenv("ENABLE_TEST_GMAIL_RETRY_LOOP") == "1"):
        gmail_retry_task = asyncio.create_task(run_gmail_push_retry_loop())

    try:
        yield
    finally:
        for bg_task in (sync_task, gmail_retry_task):
            if bg_task and not bg_task.done():
                bg_task.cancel()
                try:
                    await bg_task
                except asyncio.CancelledError:
                    pass


app = FastAPI(title=settings.PROJECT_NAME, lifespan=lifespan)

app.add_middleware(SecurityAndRateLimitMiddleware)

app.include_router(router, prefix="/api")
app.include_router(auth_router)
app.include_router(gmail_push_router)
app.include_router(gmail_pubsub_router)


@app.exception_handler(RequestValidationError)
async def handle_request_validation_error(request: Request, exc: RequestValidationError):
    if request.url.path == "/api/feedback":
        return JSONResponse(
            status_code=422,
            content={
                "detail": {
                    "code": "invalid_feedback_request",
                    "message": "Feedback request is invalid.",
                }
            },
        )
    return await request_validation_exception_handler(request, exc)


@app.get("/")
@app.get("/health")
@app.get("/live")
def health_check():
    """Lightweight liveness probe: confirms the process is running with no external dependencies."""
    return {
        "status": "running",
        "project": settings.PROJECT_NAME,
        "environment": settings.ENVIRONMENT,
    }


def _check_sqlite_readiness(db_path: str | os.PathLike) -> bool:
    import sqlite3
    with sqlite3.connect(str(db_path), timeout=2.0) as conn:
        conn.execute("SELECT 1").fetchone()
    return True


@app.get("/ready")
def readiness_check():
    """
    Readiness probe: verifies essential databases and initialization,
    while reporting optional service degradation separately.
    """
    from app.database.auth_db import get_auth_db_path
    from app.database.feedback import get_db_path as get_feedback_db_path
    from app.intelligence.threat_feeds import threat_store
    from app.engines.sender_engine import get_sender_db_path

    essential_checks: dict[str, str] = {}
    optional_checks: dict[str, str] = {}
    all_essential_ok = True

    for name, path_fn in [
        ("auth_db", get_auth_db_path),
        ("feedback_db", get_feedback_db_path),
        ("threat_feeds_db", lambda: threat_store.db_path),
    ]:
        try:
            _check_sqlite_readiness(path_fn())
            essential_checks[name] = "ok"
        except Exception as exc:
            logger.error("Readiness check failed for essential dependency %s: %s", name, type(exc).__name__)
            essential_checks[name] = "unavailable"
            all_essential_ok = False

    try:
        _check_sqlite_readiness(get_sender_db_path())
        optional_checks["sender_behavior_db"] = "ok"
    except Exception as exc:
        logger.warning("Optional dependency degraded in readiness check (sender_behavior_db): %s", type(exc).__name__)
        optional_checks["sender_behavior_db"] = "degraded"

    if settings.REDIS_URL:
        try:
            from app.api.security import rate_limiter
            if rate_limiter._redis_client:
                rate_limiter._redis_client.ping()
                optional_checks["redis"] = "ok"
            else:
                optional_checks["redis"] = "degraded_sqlite_fallback"
        except Exception:
            optional_checks["redis"] = "degraded_sqlite_fallback"
    else:
        optional_checks["redis"] = "not_configured"

    has_degradation = any(v != "ok" and v != "not_configured" for v in optional_checks.values())
    status_label = "not_ready" if not all_essential_ok else ("degraded" if has_degradation else "ready")
    payload = {
        "status": status_label,
        "initialized": bool(getattr(app.state, "initialized", bool(database_status))),
        "essential": essential_checks,
        "optional": optional_checks,
    }
    if not all_essential_ok:
        return JSONResponse(status_code=503, content=payload)
    return payload


if __name__ == "__main__":
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=(settings.ENVIRONMENT == "development"))
