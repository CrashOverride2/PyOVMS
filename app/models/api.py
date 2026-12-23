from pydantic import BaseModel, Field, EmailStr, field_validator, model_validator
from typing import Optional, List, Dict, Any
import ipaddress
import re
import unicodedata
from urllib.parse import urlparse

from app.utils.i18n_markers import N_
from app.utils.push_targets import has_unsafe_url_characters
from app.utils.timestamps import UtcDatetime

# The range of an Integer column; a larger value fails in the database.
MAX_DB_INTEGER = 2**31 - 1

# For query parameters that are compared with a text column; see _reject_nul().
NO_NUL_PATTERN = r"^[^\x00]*$"


def _reject_nul(v: Optional[str]) -> Optional[str]:
    """U+0000 is valid JSON, but no PostgreSQL text column takes it."""
    if isinstance(v, str) and '\x00' in v:
        raise ValueError(N_('must not contain control characters'))
    return v


def _without_nulls(data: Any, fields: frozenset) -> Any:
    """In a partial update, `null` for a column that cannot be NULL means "not sent"."""
    if not isinstance(data, dict):
        return data
    return {k: v for k, v in data.items() if v is not None or k not in fields}


def _validate_push_endpoint_url(v: Optional[str]) -> Optional[str]:
    """Reject non-https schemes and IP-literal private/loopback/reserved addresses."""
    v = v.strip() if v else v
    if not v:
        return v
    if has_unsafe_url_characters(v):
        # Two parsers read two hosts out of such a URL; see has_unsafe_url_characters().
        raise ValueError(N_('The URL contains characters that are not allowed.'))
    parsed = urlparse(v)
    if parsed.scheme != 'https':
        raise ValueError(N_('UnifiedPush endpoint must use https://'))
    host = (parsed.hostname or '').lower()
    if not host or host == 'localhost':
        raise ValueError(N_('UnifiedPush endpoint must not target localhost'))
    try:
        addr = ipaddress.ip_address(host)
        if not addr.is_global:
            raise ValueError(N_('UnifiedPush endpoint must use a globally routable address'))
    except ValueError as exc:
        if 'UnifiedPush' in str(exc):
            raise
        # Not an IP literal — hostname is fine (DNS resolution not done at validate time)
    return v

def _validate_ntfy_server_url(v: Optional[str]) -> Optional[str]:
    """Reject non-http/https schemes and IP-literal private/loopback/reserved addresses (SSRF prevention)."""
    v = v.strip() if v else v
    if not v:
        return v
    if has_unsafe_url_characters(v):
        raise ValueError(N_('The URL contains characters that are not allowed.'))
    parsed = urlparse(v)
    if parsed.scheme not in ('http', 'https'):
        raise ValueError(N_('NTFY server URL must use http:// or https://'))
    host = (parsed.hostname or '').lower()
    if not host or host == 'localhost':
        raise ValueError(N_('NTFY server URL must not target localhost'))
    try:
        addr = ipaddress.ip_address(host)
        if not addr.is_global:
            raise ValueError(N_('NTFY server URL must use a globally routable address'))
    except ValueError as exc:
        if 'NTFY server' in str(exc):
            raise
        # Not an IP literal — hostname is fine (DNS resolution not done at validate time)
    return v

PASSWORD_REGEX = r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?~`])[A-Za-z\d!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?~`]{12,128}$"
# Marked with N_ so the UI routes can translate it at the point of display; the API
# hands it out in English, which is correct there.
PASSWORD_ERROR_MESSAGE = N_(
    "Password must be between 12 and 128 characters long and include at least one uppercase letter, "
    "one lowercase letter, one digit, and one special character."
)

def validate_password_strength(password: str) -> str:
    """Reusable validator for password strength."""
    if not re.match(PASSWORD_REGEX, password):
        raise ValueError(PASSWORD_ERROR_MESSAGE)
    return password

class UserBase(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr
    full_name: Optional[str] = Field(None, max_length=100)
    is_active: bool = True

    _full_name_without_nul = field_validator('full_name')(_reject_nul)

    @field_validator('username')
    @classmethod
    def validate_username(cls, v: str) -> str:
        """Validate username contains only alphanumeric characters, underscore, and hyphen (no spaces or special characters)."""
        if not re.fullmatch(r'[a-zA-Z0-9_-]+', v):
            raise ValueError(N_('Username must only contain letters, numbers, underscores, and hyphens (no spaces or special characters)'))
        return v

class UserCreate(UserBase):
    password: str = Field(..., min_length=12, max_length=128)
    is_admin: bool = False
    timezone: str = Field('UTC', max_length=100)

    _timezone_without_nul = field_validator('timezone')(_reject_nul)
    _validate_password = field_validator('password')(validate_password_strength)


class UserUpdate(BaseModel):
    username: Optional[str] = Field(None, min_length=3, max_length=50)
    email: Optional[EmailStr] = None
    full_name: Optional[str] = Field(None, max_length=100)
    is_active: Optional[bool] = None
    is_admin: Optional[bool] = None
    password: Optional[str] = Field(None, min_length=12, max_length=128)
    timezone: Optional[str] = Field(None, max_length=100)
    unit_preference: Optional[str] = Field(None, max_length=10)

    # is_active and is_admin among them: NULL would get past the last-admin check.
    @model_validator(mode='before')
    @classmethod
    def null_means_not_sent(cls, data):
        return _without_nulls(data, frozenset(
            {'username', 'email', 'is_active', 'is_admin', 'timezone', 'unit_preference'}))

    _text_without_nul = field_validator('full_name', 'timezone', 'unit_preference')(_reject_nul)

    @field_validator('username')
    @classmethod
    def validate_username(cls, v: Optional[str]) -> Optional[str]:
        """Validate username contains only alphanumeric characters, underscore, and hyphen (no spaces or special characters)."""
        if v is not None and not re.fullmatch(r'[a-zA-Z0-9_-]+', v):
            raise ValueError(N_('Username must only contain letters, numbers, underscores, and hyphens (no spaces or special characters)'))
        return v

    @field_validator('password', mode='before')
    @classmethod
    def validate_optional_password(cls, value: Optional[str]) -> Optional[str]:
        if value is not None:
            return validate_password_strength(value)
        return value

class UserPasswordUpdate(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=12, max_length=128)

    _validate_new_password = field_validator('new_password')(validate_password_strength)


class UserInfo(UserBase):
    id: int
    is_admin: bool
    created_at: UtcDatetime
    updated_at: UtcDatetime
    is_totp_enabled: bool = False
    timezone: str = 'UTC'

    class Config:
        from_attributes = True

class UserInDB(UserInfo):
    hashed_password: str

# --- Token Models ---
class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    username: Optional[str] = None

# --- Vehicle Models ---
class VehicleInfo(BaseModel):
    id: Optional[int] = None
    vehicle_id: str
    vehicle_name: Optional[str] = None
    owner_username: Optional[str] = None
    protocol: str = 'both'
    notification_preference: Optional[str] = 'v3'
    enable_trip_tracking: bool = False
    enable_charge_logging: bool = False
    # null while METRIC_HISTORY_ENABLED is off, so clients hide the switch.
    enable_metric_history: Optional[bool] = False
    badge_count: int = 0

    connection_type: Optional[str] = None
    address: Optional[str] = None
    authenticated: bool = False

    latest_status_parsed: Optional[Dict[str, Any]] = None
    latest_location_parsed: Optional[Dict[str, Any]] = None
    latest_tpms_parsed: Optional[Dict[str, Any]] = None
    latest_diag_parsed: Optional[Dict[str, Any]] = None

    last_seen_tcp: Optional[UtcDatetime] = None
    last_seen_v3: Optional[UtcDatetime] = None
    last_message_at: Optional[UtcDatetime] = None
    unused_reminder_sent_at: Optional[UtcDatetime] = None
    # End of the owner's support grant (app/services/support_mode.py). A time in the
    # past is an expired grant the minute sweep has not cleared yet, not an active one.
    support_until: Optional[UtcDatetime] = None

    class Config:
        from_attributes = True

    @field_validator("enable_metric_history", mode="after")
    @classmethod
    def _metric_history_only_while_recorded(cls, value):
        from app.config import settings
        return value if settings.METRIC_HISTORY_ENABLED else None

# The vehicle server password is not a display name: it is the HMAC key for the V2
# handshake *and* the module's Mosquitto password. min_length=1 allowed a one-character
# secret, which is brute-forceable offline in seconds from a single captured handshake.
# 12 is the same floor the auto-provisioning key already used.
MIN_VEHICLE_PASSWORD_LENGTH = 12


def _one_of(v: Optional[str], allowed: tuple, message: str) -> Optional[str]:
    """`v` in the spelling the code compares with; an unknown protocol is refused."""
    if v is None:
        return None
    normalized = v.strip().lower()
    if normalized not in allowed:
        raise ValueError(message)
    return normalized


def _validate_protocol(v: Optional[str]) -> Optional[str]:
    return _one_of(v, ('v2', 'v3', 'both'), "Protocol must be 'v2', 'v3' or 'both'")


def _validate_notification_preference(v: Optional[str]) -> Optional[str]:
    if v is not None and not v.strip():
        return None
    return _one_of(v, ('v2', 'v3'), "Notification preference must be 'v2' or 'v3'")


class VehicleCreate(BaseModel):
    vehicle_id: str = Field(..., min_length=1, max_length=32)
    vehicle_name: Optional[str] = Field(None, max_length=100)
    server_password: str = Field(..., min_length=MIN_VEHICLE_PASSWORD_LENGTH, max_length=64)
    module_password: Optional[str] = Field(None, max_length=32)
    protocol: str = Field('both', description="Protocol to use: 'v2', 'v3', or 'both'")
    notification_preference: Optional[str] = Field('v3', description="For 'both' protocol, which one should send notifications: 'v2' or 'v3'")
    enable_trip_tracking: bool = False
    enable_charge_logging: bool = False
    enable_metric_history: bool = False
    badge_count: int = Field(0, ge=0, le=MAX_DB_INTEGER)
    paranoid_token: Optional[str] = Field(None, max_length=64)
    owner_id: Optional[int] = Field(None, ge=1, le=MAX_DB_INTEGER)

    _known_protocol = field_validator('protocol')(_validate_protocol)
    _known_preference = field_validator('notification_preference')(_validate_notification_preference)
    _name_without_nul = field_validator('vehicle_name')(_reject_nul)

    @field_validator('vehicle_id', mode='before')
    @classmethod
    def vehicle_id_alphanumeric_upper(cls, v):
        if not isinstance(v, str):
            raise ValueError('Vehicle ID must be a string')
        v_upper = v.upper()
        if not re.fullmatch(r"[A-Z0-9-]+", v_upper):
            raise ValueError(N_('Vehicle ID must only contain letters, numbers, and hyphens'))
        return v_upper


class VehicleUpdate(BaseModel):
    vehicle_id: Optional[str] = Field(None, min_length=1, max_length=32)
    vehicle_name: Optional[str] = Field(None, max_length=100)
    server_password: Optional[str] = Field(None, min_length=MIN_VEHICLE_PASSWORD_LENGTH, max_length=64)
    module_password: Optional[str] = Field(None, max_length=32)
    protocol: Optional[str] = None
    notification_preference: Optional[str] = None
    enable_trip_tracking: Optional[bool] = None
    enable_charge_logging: Optional[bool] = None
    enable_metric_history: Optional[bool] = None
    badge_count: Optional[int] = Field(None, ge=0, le=MAX_DB_INTEGER)
    paranoid_token: Optional[str] = Field(None, max_length=64, validate_default=False)

    @model_validator(mode='before')
    @classmethod
    def null_means_not_sent(cls, data):
        return _without_nulls(data, frozenset(
            {'vehicle_id', 'server_password', 'protocol', 'badge_count',
             'enable_trip_tracking', 'enable_charge_logging', 'enable_metric_history'}))

    _known_protocol = field_validator('protocol')(_validate_protocol)
    _known_preference = field_validator('notification_preference')(_validate_notification_preference)
    _name_without_nul = field_validator('vehicle_name')(_reject_nul)

    @field_validator('vehicle_id', mode='before')
    @classmethod
    def vehicle_id_upper_if_present(cls, v):
        if v is not None:
            if not isinstance(v, str):
                raise ValueError('Vehicle ID must be a string')
            v_upper = v.upper()
            if not re.fullmatch(r"[A-Z0-9-]+", v_upper):
                raise ValueError(N_('Vehicle ID must only contain letters, numbers, and hyphens'))
            return v_upper
        return v


class VehicleSecureInfo(VehicleInfo):
    """
    Enhanced vehicle info for detail views. 
    NOTE: Sensitive passwords (server_password, module_password) are NEVER 
    returned in API responses for security, even if they exist in the DB.
    """

# --- Command Models ---
class CommandRequest(BaseModel):
    command_code_with_args: str = Field(..., description="Full command string, e.g., '7,wakeup' or '11'")

class CommandResponse(BaseModel):
    vehicle_id: str
    response_data: Optional[str] = None
    success: bool
    error_message: Optional[str] = None

# --- Command Favorite Models ---
def _reject_control_characters(v: str) -> str:
    """One line, printable. A newline in a stored command would either be sent to
    the module as two commands or break the terminal's line rendering.

    By Unicode category, not `ord(ch) < 32`: that missed the C1 controls
    (U+0080–U+009F, NEL among them) and the LINE/PARAGRAPH SEPARATOR
    (U+2028/2029), which log viewers read as line breaks — and the label is logged.
    Cc covers C0, DEL and C1 together; Cf is deliberately allowed, because the ZWJ
    that joins an emoji sequence is one, and a label may be an emoji."""
    if any(unicodedata.category(ch) in ('Cc', 'Zl', 'Zp') for ch in v):
        raise ValueError(N_('must not contain control characters'))
    return v

class CommandFavoriteCreate(BaseModel):
    label: str = Field(..., min_length=1, max_length=40)
    command: str = Field(..., min_length=1, max_length=200)

    # Strip before the length limits apply, so "   stat   " is a 4-character command.
    @field_validator('label', 'command', mode='before')
    @classmethod
    def strip_text(cls, v):
        return v.strip() if isinstance(v, str) else v

    @field_validator('label', 'command')
    @classmethod
    def single_line(cls, v: str) -> str:
        return _reject_control_characters(v)

class CommandFavoriteInfo(BaseModel):
    id: int
    label: str
    command: str
    position: int

    class Config:
        from_attributes = True

# --- Status Models ---
class StatusResponse(BaseModel):
    vehicle_id: str
    is_connected: bool
    data: Dict[str, Any] 
    last_seen_tcp: Optional[UtcDatetime] = None
    last_message_at: Optional[UtcDatetime] = None

# --- Notification Models ---
class NtfySubscriptionRequest(BaseModel): 
    vehicle_id: str
    ntfy_topic: str

class ManualNotificationRequest(BaseModel):
    message: str
    title: Optional[str] = None
    priority: Optional[int] = 3
    tags: Optional[List[str]] = None

# --- Auto Provisioning Models ---
class AutoProvisionProfileBase(BaseModel):
    target_vehicle_id: str = Field(..., max_length=32)
    target_vehicle_name: Optional[str] = Field(None, max_length=100)
    is_active: bool = True
    owner_id: Optional[int] = None

    @field_validator('target_vehicle_id', mode='before')
    @classmethod
    def target_vehicle_id_upper(cls, v):
        return v.upper() if isinstance(v, str) else v

class AutoProvisionProfileCreate(AutoProvisionProfileBase):
    ap_key: str = Field(..., min_length=12, max_length=100)
    target_server_password: str = Field(..., min_length=MIN_VEHICLE_PASSWORD_LENGTH, max_length=32)
    target_module_password: Optional[str] = Field(None, max_length=32)
    encrypted_module_params_b64: Optional[str] = None
    owner_id: Optional[int] = Field(None, ge=1, le=MAX_DB_INTEGER)

    _text_without_nul = field_validator('target_vehicle_name', 'encrypted_module_params_b64', 'ap_key')(_reject_nul)

    @field_validator('target_vehicle_id')
    @classmethod
    def target_vehicle_id_is_a_vehicle_id(cls, v: str) -> str:
        """The V2 login creates the vehicle from this id. Not on the base class: an
        existing profile has to stay listable."""
        if not re.fullmatch(r"[A-Z0-9-]+", v):
            raise ValueError(N_('Vehicle ID must only contain letters, numbers, and hyphens'))
        return v

    @field_validator('ap_key', mode='before')
    @classmethod
    def ap_key_strip_and_validate(cls, v):
        if not isinstance(v, str):
            return v
        key = v.strip()
        if len(key) < 12:
            raise ValueError(N_("Auto-provisioning key must be at least 12 characters long."))
        return key

class AutoProvisionProfileInfo(AutoProvisionProfileBase):
    """
    Auto-provisioning profile info for list/detail views.
    NOTE: Sensitive keys and passwords are NEVER returned in API responses.
    """
    id: int
    created_at: UtcDatetime
    owner_username: Optional[str] = None

    class Config:
        from_attributes = True

# --- API Key Models ---
class ApiKeyCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100, description="A descriptive name for the API key.")
    # At most 100 years: further out the date overflows, which was a 500.
    expires_in_days: Optional[int] = Field(None, ge=1, le=36500, description="Number of days until the key expires. Leave null for no expiry.")

    @field_validator('name')
    @classmethod
    def reject_reserved_name(cls, v: str) -> str:
        """Reserved prefixes mark keys the server issues for itself and skip the quota."""
        _reject_nul(v)
        from app.crud.apikey import is_reserved_key_name

        if is_reserved_key_name(v):
            raise ValueError(N_('This API key name is reserved for internal use. Please choose another name.'))
        return v

class ApiKeyInfo(BaseModel):
    id: int
    name: str
    key_prefix: str
    created_at: UtcDatetime
    expires_at: Optional[UtcDatetime]
    last_used_at: Optional[UtcDatetime]
    is_active: bool

    class Config:
        from_attributes = True

class ApiKeyCreateResponse(ApiKeyInfo):
    full_key: str = Field(..., description="The full API key. This is shown only once.")

# --- 2FA Models ---
class TOTPSetupInfo(BaseModel):
    otpauth_uri: str 

class TOTPEnableRequest(BaseModel):
    totp_code: str = Field(..., min_length=6, max_length=6, description="The 6-digit code from the authenticator app.")

# --- Metrics Models ---
class AvailableMetricsResponse(BaseModel):
    vehicle_id: str
    v2_metrics: List[str] = Field(..., description="A list of available metric names from the V2 protocol cache.")
    v3_metrics: List[str] = Field(..., description="A list of available metric names from the live V3 MQTT data.")

class MetricsQueryRequest(BaseModel):
    metric_names: List[str] = Field(..., description="A list of metric names to query.", min_length=1, max_length=100)

class MetricsQueryResponse(BaseModel):
    vehicle_id: str
    metrics: Dict[str, Any] = Field(..., description="A dictionary of the requested metrics and their current values. Unavailable metrics will have a value of null.")

# --- Data Log / Crash Log Models ---

class DataLogTypeInfo(BaseModel):
    record_type: str
    description: Optional[str] = Field(None, description="Set for record types known to DATALOG_DEFINITIONS.")
    fields: List[str] = Field(default_factory=list, description="Column names for known record types, empty otherwise.")
    total_records: int = 0
    distinct_records: int = 0
    first: Optional[UtcDatetime] = Field(
        None, description="Timestamp of the oldest stored record of this type (UTC)."
    )
    last: Optional[UtcDatetime] = Field(
        None, description="Timestamp of the newest stored record of this type (UTC)."
    )

class DataLogSummaryResponse(BaseModel):
    vehicle_id: str
    types: List[DataLogTypeInfo]

class DataLogRecord(BaseModel):
    timestamp: Optional[UtcDatetime] = None
    record_number: Optional[int] = None
    fields: List[str] = Field(default_factory=list)

class DataLogRecordsResponse(BaseModel):
    vehicle_id: str
    record_type: str
    description: Optional[str] = None
    headers: List[str] = Field(..., description="Named columns where known, F1..Fn otherwise.")
    records: List[DataLogRecord]
    page: int
    page_size: int
    has_more: bool

class CrashLogEntry(BaseModel):
    timestamp: Optional[UtcDatetime] = None
    record_type: str
    protocol: str = Field(..., description="'v2' or 'v3', derived from the record type prefix.")
    firmware: Optional[str] = None
    build_id: Optional[str] = None
    reason_code: Optional[str] = None
    reason_text: Optional[str] = None
    is_abort: bool = False
    pc: Optional[str] = None
    exc_cause: Optional[str] = None
    crash_task_name: Optional[str] = None
    crash_task_prio: Optional[str] = None
    running_task_name: Optional[str] = None
    running_task_prio: Optional[str] = None
    backtrace: Optional[str] = None

class DebugLogEntry(BaseModel):
    timestamp: Optional[UtcDatetime] = None
    record_type: str
    protocol: str = Field(..., description="'v2' or 'v3', derived from the record type prefix.")
    data: str

class VehicleLogsResponse(BaseModel):
    vehicle_id: str
    crash_logs: List[CrashLogEntry]
    debug_logs: List[DebugLogEntry]
    truncated: bool = Field(
        False,
        description=(
            "True when the response byte budget, not `limit`, decided where the lists "
            "ended. Lower `limit` and page through by narrowing the set if you hit it."
        ),
    )

# --- Push Subscription Models ---

class PushSubscriptionInfo(BaseModel):
    """One notification target of a vehicle.

    [endpoint] is deliberately absent for 'fcm', 'apns' and 'up'. The first two hold a
    device push token; the third holds the distributor URL a UnifiedPush client handed
    us, and posting to that URL is the whole authorisation needed to notify the device.
    All three are therefore credentials for sending to that device, and none has any
    business being read back out of the API — the web UI shows "Token registered" for
    the same reason, and never renders the UnifiedPush endpoint at all. The ntfy auth
    fields are never projected here.

    An ntfy topic *is* returned: it is what the user typed and has to see to recognise
    the entry, and on its own it does not authorise anything the server would accept.
    """
    id: int
    push_type: str = Field(..., description="'fcm', 'apns', 'up', 'ntfy' or 'email'")
    device_id: str
    endpoint: Optional[str] = Field(
        None,
        description="Null for 'fcm'/'apns'/'up' — a push token or distributor URL is never returned.",
    )
    ntfy_server_url: Optional[str] = None
    has_auth: bool = Field(False, description="True when the ntfy target carries stored credentials.")
    confirmed: bool = Field(
        True, description="False for an e-mail address not confirmed yet; nothing is sent there.")
    created_at: UtcDatetime

    class Config:
        from_attributes = True

class PushSubscriptionListResponse(BaseModel):
    vehicle_id: str
    subscriptions: List[PushSubscriptionInfo]
