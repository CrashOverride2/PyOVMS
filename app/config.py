from pydantic_settings import BaseSettings
from pydantic import Field, field_validator
from pathlib import Path
import os
from typing import Optional, List, Union
import logging

logger = logging.getLogger(__name__)

class Settings(BaseSettings):
    DATABASE_URL: str = "sqlite:///./ovms_py.db"

    # Database connection pooling. Ignored for SQLite, which uses SQLAlchemy's
    # SingletonThreadPool/NullPool and rejects these arguments.
    #
    # The numbers match Karto's, deliberately: both services normally point at the same
    # PostgreSQL server, so the ceiling that matters is the sum of the two pools against
    # that server's max_connections. Raising one side alone is how you find out what
    # happens when the other cannot get a connection.
    #
    # pool_timeout is the reason there is a limit at all: without it a caller that cannot
    # get a connection waits forever, so an overloaded database turns into a pile of
    # blocked requests instead of a visible error. The 2s broadcaster and the V2 TCP
    # servers share this event loop, so "waits forever" means the whole server.
    DB_POOL_SIZE: int = 10
    DB_MAX_OVERFLOW: int = 10
    # Short, because some callers wait on the event loop.
    DB_POOL_TIMEOUT_SECONDS: int = 5


    NTFY_SERVER: Optional[str] = "https://ntfy.sh" 
    NTFY_DEFAULT_TOPIC: str = "ovms_alerts_python"
    NTFY_AUTH_METHOD: Optional[str] = None 
    NTFY_AUTH_TOKEN: Optional[str] = None 
    NTFY_AUTH_USER: Optional[str] = None 
    NTFY_AUTH_PASSWORD: Optional[str] = None 
    NTFY_AUTH_QUERY_PARAM_NAME: str = "token" 

    EMAIL_HOST: Optional[str] = None
    EMAIL_PORT: int = 587
    EMAIL_USE_TLS: bool = True
    EMAIL_USE_SSL: bool = False
    EMAIL_USERNAME: Optional[str] = None
    EMAIL_PASSWORD: Optional[str] = None
    EMAIL_SENDER: Optional[str] = None

    # Outbound mail queue (app/notifications/email_queue.py). The worker count is also
    # the ceiling on concurrent SMTP connections this server opens, which is the number
    # providers care about.
    EMAIL_QUEUE_WORKERS: int = 2
    EMAIL_QUEUE_MAX_SIZE: int = 1000
    EMAIL_QUEUE_MAX_ATTEMPTS: int = 5

    # --- Notification throughput -------------------------------------------------
    #
    # Every queue in this path is bounded, and every bound is here rather than hard-coded,
    # because the right value depends on the fleet size and these are the knobs to reach
    # for when notifications start arriving late.
    #
    # NOTIFY_DISPATCH_* is the stage between the MQTT network thread and the fan-out: a
    # worker holds a database session only long enough to build the plan. NOTIFY_FANOUT_
    # WORKERS is the number of outbound push requests in flight at once across the whole
    # server — it needs to cover the fleet, not one vehicle, since a worker is held for
    # one request now that retries are deferred rather than slept through.
    #
    # NOTIFY_DATA_* is the history-record path (`notify/data`). One worker on purpose:
    # records for a vehicle must be stored in the order they arrived, and the queue is
    # deep because a module that has been asleep flushes its whole buffer at once. It
    # applies back-pressure instead of dropping — the records are data, not alerts.
    NOTIFY_DISPATCH_WORKERS: int = 8
    NOTIFY_DISPATCH_QUEUE_SIZE: int = 2000
    NOTIFY_FANOUT_WORKERS: int = 32
    NOTIFY_DATA_QUEUE_SIZE: int = 20000

    # Sustained rate per vehicle, and how many notifications may arrive back-to-back
    # before it applies. A single event on a module routinely produces two or three
    # messages (charge stopped, charge complete, range); a burst of 1 delivered the
    # first and discarded the rest.
    NOTIFY_RATE_LIMIT_INTERVAL_SECONDS: float = 10.0
    NOTIFY_RATE_LIMIT_BURST: int = 4

    # The live-data WebSocket (`vehicle:<id>` topics). The interval is how often the
    # broadcaster looks at every watched vehicle; a topic is only sent when its
    # payload changed, so a shorter interval costs queries, not bandwidth. The send
    # timeout is how long one peer that has stopped reading may hold the tick before
    # it is cut off — well under the 20 s protocol ping, which is what would otherwise
    # end it.
    WS_BROADCAST_INTERVAL_SECONDS: float = 2.0
    WS_SEND_TIMEOUT_SECONDS: float = 5.0
    # How many `vehicle:` subscribes one socket may have looked up in the database
    # back-to-back, and how many per second after that. A subscribe past the budget
    # is delayed, never refused: a dashboard sends one per card when it connects,
    # so the burst is sized for a fleet page. Without a bound, subscribe and
    # unsubscribe in a loop was one threadpool query per message.
    WS_SUBSCRIBE_LOOKUP_BURST: int = 250
    WS_SUBSCRIBE_LOOKUPS_PER_SECOND: float = 10.0

    FCM_CREDENTIALS_PATH: Optional[str] = None 

    APNS_AUTH_KEY_PATH: Optional[str] = None 
    APNS_KEY_ID: Optional[str] = None 
    APNS_TEAM_ID: Optional[str] = None 
    APNS_TOPIC: Optional[str] = None 
    APNS_SERVER_MODE: str = "production" 
    APNS_DELIVERY_METHOD: str = "apns" 

    @field_validator('APNS_DELIVERY_METHOD')
    @classmethod
    def validate_apns_delivery_method(cls, v: str) -> str:
        method = v.lower()
        if method not in ['apns', 'fcm']:
            raise ValueError('APNS_DELIVERY_METHOD must be either "apns" or "fcm"')
        return method

    ALLOW_FCM_TOKEN_FROM_V2: bool = True
    ALLOW_APNS_TOKEN_FROM_V2: bool = False

    SERVER_HOST: str = "0.0.0.0"
    TCP_PORT: int = 6867
    TCP_SSL_PORT: int = 6870
    HTTP_PORT: int = 8000 
    SERVER_VERSION: str = "2.8.2"
    SERVER_BASE_URL: str = "http://localhost:8000"

    SSL_CERT_FILE: Optional[str] = "cert.pem"
    SSL_KEY_FILE: Optional[str] = "key.pem"

    TIMEOUT_CAR_IDLE: int = 960 
    TIMEOUT_APP_IDLE: int = 1200 
    TIMEOUT_TCP_INITIAL_AUTH: int = 60
    TIMEOUT_CHARGE_IDLE: int = 1800
    TCP_IDLE_CHECK_INTERVAL: int = 60

    # Metric history; DAILY_RETENTION_DAYS 0 = kept for good.
    METRIC_HISTORY_ENABLED: bool = True
    METRIC_HISTORY_RETENTION_DAYS: int = 90
    METRIC_HISTORY_DAILY_RETENTION_DAYS: int = 0
    # One row per metric per interval: parked / driving or charging.
    METRIC_HISTORY_MIN_INTERVAL_SECONDS: int = 300
    METRIC_HISTORY_ACTIVE_INTERVAL_SECONDS: int = 60
    METRIC_HISTORY_HEARTBEAT_SECONDS: int = 3600
    METRIC_HISTORY_SILENCE_SECONDS: int = 1200
    # A `both` vehicle's V2 values count only after V3 has been silent this long.
    METRIC_HISTORY_V2_FALLBACK_SECONDS: int = 900
    METRIC_HISTORY_FLUSH_SECONDS: int = 30

    TCP_KEEPIDLE: int = 240
    TCP_KEEPINTVL: int = 240
    TCP_KEEPCNT: int = 9

    TCP_SERVER_PING_INTERVAL: int = 60

    LOG_LEVEL: str = "INFO"
    LOG_HISTORY_DAYS: int = 7 
    # Days the security audit log is kept; 0 keeps it for good.
    SECURITY_EVENTS_RETENTION_DAYS: int = Field(0, ge=0, le=36500)
    LOG_FILE: Optional[str] = "pyovms_control.log"
    DEBUG_TCP_PACKETS: bool = False

    # Now used only to sign CSRF tokens. Session JWTs moved to the Ed25519 key pair
    # below; this value is purely local and must not be shared with another service.
    SECRET_KEY_JWT: str = "another_super_secret_key_for_jwt_change_this_for_production"
    SECRET_KEY_SESSION: str = "another_super_secret_key_for_session_change_this_for_production"

    # Session token signing. base64 of the raw 32-byte Ed25519 values; run.py generates
    # them on first start. Only JWT_PUBLIC_KEY is copied to the Karto service — it needs
    # to verify tokens, never to issue them.
    JWT_PRIVATE_KEY: Optional[str] = None
    JWT_PUBLIC_KEY: Optional[str] = None

    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60  # 1 hour

    ALLOW_USER_REGISTRATION: bool = False
    EMAIL_VERIFICATION_TOKEN_EXPIRE_HOURS: int = 24
    PASSWORD_RESET_TOKEN_EXPIRE_HOURS: int = 1
    SEND_ADMIN_REGISTRATION_EMAIL: bool = True

    FORWARDED_ALLOW_IPS: str = "127.0.0.1"

    # Force secure cookies even if not detecting HTTPS (for reverse proxy setups)
    FORCE_SECURE_COOKIES: bool = True
    MAX_API_KEYS_PER_USER: int = 50

    # --- Configuration backups (OVMS Connect app) --------------------------------
    #
    # The app can keep snapshots of its own configuration on the account — themes,
    # vehicle layouts, dashboard slots, custom commands — so a reinstall or a new
    # phone is set up from the server instead of by hand. A snapshot is plain JSON
    # text of a few tens of KiB: it carries no credentials (the router refuses a
    # payload that names any) and no images (those stay in the app's local ZIP
    # export). See app/crud/config_backup.py for the retention rules.
    #
    # `auto` snapshots roll — at most CONFIG_BACKUP_MAX_AUTO per (user, device),
    # the oldest evicted on insert. `manual` snapshots are pinned and never
    # evicted; the cap is enforced by refusing the create with 409 instead.
    CONFIG_BACKUP_ENABLED: bool = True
    CONFIG_BACKUP_MAX_AUTO: int = 10
    CONFIG_BACKUP_MAX_MANUAL: int = 10
    # Devices with an auto window per user. device_id is chosen by the client, so
    # without this every new id opened another window of MAX_AUTO rows and the only
    # bound on the row count was the character quota — some 440,000 rows of minimal
    # documents. The device whose newest auto row is oldest loses its auto rows
    # when a new device would exceed this; pinned rows are never touched. At least 1.
    CONFIG_BACKUP_MAX_DEVICES: int = 20
    # A new auto snapshot younger than this *replaces* the newest one rather than
    # adding a row, so the window measures time instead of app switches. 0 = FIFO.
    CONFIG_BACKUP_AUTO_COALESCE_MINUTES: int = 360
    # Below this an auto upload of *unchanged* content is answered 200 without
    # touching the row at all — the cheap guard against a client whose dirty flag
    # never clears. Changed content is always stored (coalesced or created).
    CONFIG_BACKUP_MIN_AUTO_INTERVAL_SECONDS: int = 60
    # One snapshot, as JSON text (256 KiB). Generous against the real case and an
    # honest limit, because the column holds exactly this text.
    CONFIG_BACKUP_MAX_PAYLOAD_CHARS: int = 262_144
    # Everything one user may keep (8 MiB) — the knob for operators.
    CONFIG_BACKUP_MAX_TOTAL_CHARS_PER_USER: int = 8_388_608

    OTP_ISSUER_NAME: str = "PyOVMS"
    TOTP_ENCRYPTION_KEY: str = "0gXIqS9Z0kZ-Yg7tJ2eX_rU8wH6vI9nL0fA3cE1bS2k=_change_this_strong_random_key"
    TOTP_ENCRYPTION_KEY_V2: Optional[str] = None  # For key rotation

    @field_validator('TOTP_ENCRYPTION_KEY', 'TOTP_ENCRYPTION_KEY_V2')
    @classmethod
    def fernet_key_alphabet(cls, v: Optional[str]) -> Optional[str]:
        """Accept a key in plain base64 (`openssl rand -base64 32`): cryptography refuses
        `+` and `/` in a Fernet key since 51.0."""
        return v.translate(str.maketrans("+/", "-_")) if v else v

    # WebAuthn/FIDO2 Configuration
    WEBAUTHN_RP_ID: str = "localhost"  # Your domain (e.g., "example.com")
    WEBAUTHN_RP_NAME: str = "PyOVMS"  # Display name for your service
    WEBAUTHN_ORIGIN: str = "http://localhost:8000"  # Full origin URL (e.g., "https://example.com")
    # Comma-separated list of trusted Android APK key-hash origins, e.g.:
    # "android:apk-key-hash:abc123,android:apk-key-hash:def456"
    WEBAUTHN_TRUSTED_ANDROID_ORIGINS: Union[List[str], str] = []

    @field_validator('WEBAUTHN_TRUSTED_ANDROID_ORIGINS', mode='before')
    @classmethod
    def assemble_android_origins(cls, v: Union[List[str], str]) -> List[str]:
        if isinstance(v, str):
            return [o.strip() for o in v.split(',') if o.strip()]
        return v

    MQTT_PASSWD_FILE: Optional[str] = None 
    MQTT_ACL_FILE: Optional[str] = None 
    # FlashMQ's log, read to notice refused MQTT logins. Unset = V2 only.
    MQTT_BROKER_LOG_FILE: Optional[str] = None
    MQTT_BROKER_HOST: Optional[str] = None
    MQTT_BROKER_PORT: int = 1883 
    
    MQTT_BACKEND_METRICS_SUB_USER: Optional[str] = "pyovms_metrics_sub"
    MQTT_BACKEND_METRICS_SUB_PASS: Optional[str] = "changeme_metrics_sub_password"
    MQTT_BACKEND_NOTIFY_SUB_USER: Optional[str] = "pyovms_notify_sub"
    MQTT_BACKEND_NOTIFY_SUB_PASS: Optional[str] = "changeme_notify_sub_password"
    MQTT_BACKEND_INTERACTIVE_USER: Optional[str] = "pyovms_interactive"
    MQTT_BACKEND_INTERACTIVE_PASS: Optional[str] = "changeme_interactive_password"
    # Deletes retained data of removed vehicles (`topic readwrite ovms/#`). No password = off.
    MQTT_BACKEND_RETAIN_PURGE_USER: Optional[str] = "pyovms_retain_purge"
    MQTT_BACKEND_RETAIN_PURGE_PASS: Optional[str] = None
    MQTT_INTERACTIVE_CLIENT_ID_PREFIX: str = "term"
    
    # Target of the "Source Code" link in the page footer. PyOVMS is GPL-3.0, which
    # carries no network clause — publishing your changes is only required when you
    # DISTRIBUTE modified binaries or source, not when you merely run a modified copy
    # as a service. Pointing this at your own fork is still the courteous thing to do.
    SOURCE_CODE_URL: str = "https://github.com/CrashOverride2/PyOVMS"

    # Optional footer links. Both are instance-specific and hidden while unset, so a
    # fresh deployment never advertises somebody else's firmware mirror or donation page.
    FIRMWARE_REPO_URL: Optional[str] = None
    DONATION_URL: Optional[str] = None

    SUPPORTED_LOCALES: Union[List[str], str] = ["en", "de", "fr", "es"]
    BABEL_DEFAULT_LOCALE: str = "en"
    BABEL_TRANSLATION_DIRECTORIES: str = "app/translations" 
    BABEL_LANG_COOKIE_NAME: str = "Babel-Locale"

    @field_validator('SUPPORTED_LOCALES', mode='before')
    @classmethod
    def assemble_supported_locales(cls, v: Union[List[str], str]) -> List[str]:
        if isinstance(v, str):
            return [lang.strip() for lang in v.split(',') if lang.strip()]
        return v

    # --- Karto Trip Tracking Integration (Optional) ---
    ENABLE_KARTO_TRIP_TRACKING: bool = False
    KARTO_MQTT_USER: Optional[str] = "karto_service_user"
    KARTO_MQTT_PASSWORD: Optional[str] = "a_very_strong_mqtt_password_for_karto"

    # --- Protomaps Integration (Optional) ---
    PROTOMAPS_URL: Optional[str] = None

    class Config:
        env_file = ".env"
        env_file_encoding = 'utf-8'
        if not Path(".env").exists() and Path(__file__).resolve().parent.parent / ".env":
            env_file = str(Path(__file__).resolve().parent.parent / ".env")
        elif not Path(".env").exists() and os.getenv("ENV_FILE_PATH"):
             env_file = os.getenv("ENV_FILE_PATH")

settings = Settings()

logger.info(f"Loaded SUPPORTED_LOCALES: {settings.SUPPORTED_LOCALES}")

def get_settings() -> Settings:
    """Get application settings instance."""
    return settings
