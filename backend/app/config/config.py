import os
from pydantic import PrivateAttr
from pydantic_settings import BaseSettings, SettingsConfigDict

MIN_PRODUCTION_API_KEY_LENGTH = 24
MIN_GMAIL_HMAC_SECRET_LENGTH = 32

KNOWN_INSECURE_API_KEYS = frozenset({
    "secureshield_dev_secret_key_2026",
    "secureshield_render_prod_key_2026_x89a",
    "your_secureshield_api_key_here",
    "test-api-key",
    "changeme",
    "secret",
})

KNOWN_INSECURE_GMAIL_HMAC_SECRETS = frozenset({
    "secureshield-dev-gmail-hmac-secret-2026",
    "your_gmail_account_hmac_secret_here",
    "changeme",
    "secret",
    "test-hmac-secret",
})

KNOWN_INSECURE_GOOGLE_CLIENT_IDS = frozenset({
    "expected-client-id.apps.googleusercontent.com",
    "your_google_oauth_client_id_here.apps.googleusercontent.com",
    "your_google_client_id_here",
})


class Settings(BaseSettings):
    PROJECT_NAME: str = "SecureShield AI"
    ENVIRONMENT: str = "development"
    
    # API key for authenticating backend requests from authorized clients
    # In production, default dev key must be overridden via environment variable
    API_KEY: str | None = "secureshield_dev_secret_key_2026"

    # Base directory for SQLite databases and local data files
    DATA_DIR: str | None = None

    # Google OAuth2 Client ID for token audience validation
    # Default provided for local development and test fixtures; strictly enforced in production
    GOOGLE_CLIENT_ID: str | None = "expected-client-id.apps.googleusercontent.com"

    # Distributed Rate Limiting (Redis URL, or SQLite shared database if not set)
    REDIS_URL: str | None = None

    # Trusted proxy IPs or CIDRs allowed to supply X-Forwarded-For headers
    TRUSTED_PROXIES: str = "127.0.0.1,::1,testclient,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

    # Threat Intelligence external API keys
    GOOGLE_SAFE_BROWSING_API_KEY: str | None = None
    VIRUSTOTAL_API_KEY: str | None = None
    ABUSEIPDB_API_KEY: str | None = None
    ALIENVAULT_OTX_API_KEY: str | None = None

    # External threat intelligence timeout
    EXTERNAL_INTEL_TIMEOUT_SECONDS: float = 4.0

    # Gmail Cloud Pub/Sub & Firebase Cloud Messaging (FCM) configuration
    GMAIL_PUSH_ENABLED: bool = False
    GMAIL_PUBSUB_TOPIC: str | None = None
    GMAIL_PUBSUB_SUBSCRIPTION: str | None = None
    GMAIL_PUBSUB_AUDIENCE: str | None = None
    GMAIL_PUBSUB_SERVICE_ACCOUNT_EMAIL: str | None = None
    FCM_PROJECT_ID: str | None = None
    FCM_SERVICE_ACCOUNT_JSON: str | None = None
    GMAIL_ACCOUNT_HMAC_SECRET: str | None = None

    def is_gmail_push_enabled(self) -> bool:
        if "GMAIL_PUSH_ENABLED" in self._explicit_init_fields:
            return bool(self.GMAIL_PUSH_ENABLED)
        env_val = os.getenv("GMAIL_PUSH_ENABLED")
        if env_val is not None:
            return env_val.strip().lower() in ("1", "true", "yes", "on")
        return bool(self.GMAIL_PUSH_ENABLED)

    def is_gmail_hmac_configured(self) -> bool:
        raw = self._resolve_production_secret("GMAIL_ACCOUNT_HMAC_SECRET")
        clean = (raw or "").strip()
        if not clean or clean in KNOWN_INSECURE_GMAIL_HMAC_SECRETS:
            return False
        return len(clean) >= MIN_GMAIL_HMAC_SECRET_LENGTH

    def is_gmail_pubsub_configured(self) -> bool:
        return bool(
            (os.getenv("GMAIL_PUBSUB_TOPIC") or self.GMAIL_PUBSUB_TOPIC or "").strip()
            and (os.getenv("GMAIL_PUBSUB_SUBSCRIPTION") or self.GMAIL_PUBSUB_SUBSCRIPTION or "").strip()
            and (os.getenv("GMAIL_PUBSUB_AUDIENCE") or self.GMAIL_PUBSUB_AUDIENCE or "").strip()
            and (os.getenv("GMAIL_PUBSUB_SERVICE_ACCOUNT_EMAIL") or self.GMAIL_PUBSUB_SERVICE_ACCOUNT_EMAIL or "").strip()
        )

    def is_fcm_configured(self) -> bool:
        return bool(
            (os.getenv("FCM_PROJECT_ID") or self.FCM_PROJECT_ID or "").strip()
            and (os.getenv("FCM_SERVICE_ACCOUNT_JSON") or self.FCM_SERVICE_ACCOUNT_JSON or "").strip()
        )

    def is_gmail_push_ready(self) -> bool:
        if not self.is_gmail_push_enabled():
            return False
        hmac_ok = self.is_gmail_hmac_configured() if self.is_production() else bool(
            (os.getenv("GMAIL_ACCOUNT_HMAC_SECRET") or self.GMAIL_ACCOUNT_HMAC_SECRET or "dev").strip()
        )
        return hmac_ok and self.is_gmail_pubsub_configured() and self.is_fcm_configured()

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    _explicit_init_fields: frozenset[str] = PrivateAttr(default_factory=frozenset)

    def __init__(self, **values):
        super().__init__(**values)
        self._explicit_init_fields = frozenset(values.keys())

    @property
    def resolved_data_dir(self) -> str:
        env_data_dir = os.getenv("DATA_DIR")
        if env_data_dir:
            return os.path.abspath(env_data_dir)
        if self.DATA_DIR:
            return os.path.abspath(self.DATA_DIR)
        return os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "data"))

    @property
    def trusted_proxy_list(self) -> list[str]:
        return [p.strip() for p in self.TRUSTED_PROXIES.split(",") if p.strip()]

    def resolve_environment(self) -> str:
        """Returns the normalized runtime environment name consistently."""
        if "ENVIRONMENT" in self._explicit_init_fields:
            return (self.ENVIRONMENT or "development").strip().lower()
        env_val = os.getenv("ENVIRONMENT")
        if env_val is not None and env_val.strip():
            return env_val.strip().lower()
        return (self.ENVIRONMENT or "development").strip().lower()

    def is_production(self) -> bool:
        """Returns True when running in the production environment."""
        return self.resolve_environment() == "production"

    def _resolve_production_secret(self, field_name: str) -> str | None:
        """
        Resolve a required production credential from explicit constructor arguments
        or the runtime process environment (os.environ), never from class defaults or .env.
        """
        if field_name in self._explicit_init_fields:
            return getattr(self, field_name, None)
        return os.getenv(field_name)

    def validate_production_configuration(self) -> None:
        """Enforces that production builds have non-default, strong secrets explicitly configured."""
        if self.is_production():
            raw_key = self._resolve_production_secret("API_KEY")
            clean_key = (raw_key or "").strip()
            if not clean_key or clean_key in KNOWN_INSECURE_API_KEYS:
                raise ValueError(
                    "Production security violation: API_KEY must be explicitly set via environment "
                    "and cannot use a default, placeholder, or previously exposed secret."
                )
            if len(clean_key) < MIN_PRODUCTION_API_KEY_LENGTH:
                raise ValueError(
                    f"Production security violation: API_KEY must be at least {MIN_PRODUCTION_API_KEY_LENGTH} characters."
                )

            raw_client_id = self._resolve_production_secret("GOOGLE_CLIENT_ID")
            clean_client_id = (raw_client_id or "").strip()
            if not clean_client_id or clean_client_id in KNOWN_INSECURE_GOOGLE_CLIENT_IDS:
                raise ValueError(
                    "Production security violation: GOOGLE_CLIENT_ID must be explicitly configured in production "
                    "and cannot use test/development defaults."
                )

            if self.is_gmail_push_enabled():
                if not self.is_gmail_hmac_configured():
                    raise ValueError(
                        f"Production security violation: GMAIL_ACCOUNT_HMAC_SECRET must be at least "
                        f"{MIN_GMAIL_HMAC_SECRET_LENGTH} characters and cannot use a placeholder secret when Gmail push is enabled."
                    )
                if not self.is_gmail_pubsub_configured():
                    raise ValueError(
                        "Production security violation: GMAIL_PUBSUB_TOPIC, GMAIL_PUBSUB_SUBSCRIPTION, "
                        "GMAIL_PUBSUB_AUDIENCE, and GMAIL_PUBSUB_SERVICE_ACCOUNT_EMAIL must all be configured when Gmail push is enabled."
                    )
                if not self.is_fcm_configured():
                    raise ValueError(
                        "Production security violation: FCM_PROJECT_ID and FCM_SERVICE_ACCOUNT_JSON must be configured when Gmail push is enabled."
                    )

settings = Settings()
