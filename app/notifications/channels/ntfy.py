"""NTFY delivery.

The server URL, the topic and the credentials are all per-vehicle and user-supplied,
which is what makes this the most exposed channel in the subsystem: the request carries
the user's own NTFY token, and the URL is assembled from values they control.
"""

import base64
import logging
from typing import List, Optional
from urllib.parse import urlencode

from app.config import settings
from app.notifications.errors import TransientDeliveryError
from app.notifications.outbound import post, redact_url
from app.utils.email_validation import sanitize_header_value
from app.utils.push_targets import is_valid_ntfy_topic, normalize_ntfy_topic

logger = logging.getLogger(__name__)

# NTFY rejects priorities outside 1..5 with a 400; clamping keeps a bad value from
# turning into a delivery failure.
_MIN_PRIORITY, _MAX_PRIORITY = 1, 5

_EMOJI_TAG_CHARS = frozenset("IAWEF")


def _utf8_header(value: str) -> str:
    """A header value whose bytes on the wire are UTF-8 (http.client encodes latin-1).
    Cleaned before encoding."""
    return sanitize_header_value(value).encode("utf-8", "replace").decode("latin-1")


def send_ntfy_notification(
    topic: str,
    title: str,
    message: str,
    priority: int = 3,
    tags: Optional[List[str]] = None,
    server_url: Optional[str] = None,
    auth_method: Optional[str] = None,
    auth_token: Optional[str] = None,
    auth_user: Optional[str] = None,
    auth_password: Optional[str] = None,
    auth_query_param_name: Optional[str] = None,
) -> bool:

    own_server = (server_url or "").strip()
    if own_server.rstrip("/") == (settings.NTFY_SERVER or "").strip().rstrip("/"):
        # The operator's server written out instead of left empty.
        own_server = ""
    ntfy_server_to_use = own_server or settings.NTFY_SERVER
    actual_topic_to_use = normalize_ntfy_topic(topic)
    if not own_server:
        # The operator's credentials go to the operator's server only.
        auth_method = auth_method if auth_method is not None else settings.NTFY_AUTH_METHOD
        auth_token = auth_token if auth_token is not None else settings.NTFY_AUTH_TOKEN
        auth_user = auth_user if auth_user is not None else settings.NTFY_AUTH_USER
        auth_password = auth_password if auth_password is not None else settings.NTFY_AUTH_PASSWORD
        if auth_query_param_name is None:
            auth_query_param_name = settings.NTFY_AUTH_QUERY_PARAM_NAME

    if not ntfy_server_to_use:
        logger.warning("NTFY server (resolved) not configured. Skipping NTFY notification.")
        return False
    if not actual_topic_to_use:
        logger.warning("NTFY topic (resolved) is empty. Skipping NTFY notification.")
        return False
    if not is_valid_ntfy_topic(actual_topic_to_use):
        logger.error(
            "NTFY topic %r is not a valid topic name; refusing to send. Allowed "
            "characters: letters, digits, '.', '_' and '-' (max 100), and at least "
            "one letter or digit.",
            actual_topic_to_use[:80],
        )
        return False

    url = f"{ntfy_server_to_use.rstrip('/')}/{actual_topic_to_use}"

    # sanitize_header_value on every header we build from message data.
    #
    # The title comes from the vehicle's notification text and the tags from the
    # topic. The e-mail path already ran them through this helper; the NTFY path did
    # not, so a CR/LF in either could append headers to the request that carries the
    # user's NTFY auth token.
    headers = {
        "Title": _utf8_header(title),
        "Priority": str(max(_MIN_PRIORITY, min(_MAX_PRIORITY, int(priority)))),
        "Markdown": "yes",
    }
    if tags:
        safe_tags = [_utf8_header(t).replace(",", " ") for t in tags]
        safe_tags = [t for t in safe_tags if t]
        emoji_tag = next((tag for tag in safe_tags if len(tag) == 1 and tag.upper() in _EMOJI_TAG_CHARS), None)
        if safe_tags:
            if emoji_tag:
                headers["Tags"] = ",".join(safe_tags) + f",{emoji_tag.lower()}"
            else:
                headers["Tags"] = ",".join(safe_tags)

    query_params = None
    if auth_method and auth_method.lower() != "none":
        method = auth_method.lower()
        if method == "bearer" and auth_token:
            headers["Authorization"] = f"Bearer {auth_token}"
        elif method == "basic" and auth_user and auth_password:
            user_pass = f"{auth_user}:{auth_password}"
            basic_auth_token = base64.b64encode(user_pass.encode()).decode()
            headers["Authorization"] = f"Basic {basic_auth_token}"
        elif method == "query" and auth_token:
            param_name = auth_query_param_name or "token"
            separator = "&" if "?" in url else "?"
            query_params = separator + urlencode({param_name: auth_token})

    if query_params:
        url += query_params

    # A server URL may carry userinfo.
    server_for_log = redact_url(ntfy_server_to_use)
    try:
        status_code, body = post(url, headers=headers, data=message.encode("utf-8"))
    except ValueError as e:
        logger.error(f"NTFY: Blocked outbound request — {e}")
        return False

    if status_code == 200:
        logger.info(f"NTFY notification sent to {actual_topic_to_use} on {server_for_log}: '{title}'")
        return True

    if status_code == 429 or status_code >= 500:
        # Public NTFY instances rate-limit with 429 and the backoff is exactly the right
        # answer. Previously any non-200 was a permanent failure and the message was lost.
        #
        # Raised rather than retried here: the dispatcher classifies this and hands it to
        # the retry scheduler, so the wait costs a heap entry instead of the worker thread
        # this call is running on.
        raise TransientDeliveryError(
            f"NTFY server {server_for_log} returned HTTP {status_code}"
        )

    logger.error(
        f"NTFY: Failed to send to {actual_topic_to_use} on {server_for_log}. "
        f"Status: {status_code}, Response: {body}"
    )
    return False
