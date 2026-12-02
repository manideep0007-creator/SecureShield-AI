import os
from pydantic import PrivateAttr
from pydantic_settings import BaseSettings, SettingsConfigDict

MIN_PRODUCTION_API_KEY_LENGTH = 24

KNOWN_INSECURE_API_KEYS = frozenset({
    "secureshield_dev_secret_key_2026",
    "secureshield_render_prod_key_2026_x89a",
    "your_secureshield_api_key_here",
    "test-api-key",
    "changeme",
    "secret",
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

settings = Settings()
