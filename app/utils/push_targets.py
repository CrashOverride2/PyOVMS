"""What a stored notification target may look like. One copy, used where a target is
entered (web form, API) and where it is sent to.
"""
import re
import unicodedata
from typing import Optional

from app.utils.i18n_markers import N_

# The topic becomes a path segment of the request that carries the owner's ntfy token.
# The lookahead refuses '.' and '..'.
_NTFY_TOPIC_RE = re.compile(r"(?=.*[A-Za-z0-9])[A-Za-z0-9_.-]{1,100}")


INVALID_NTFY_TOPIC_MESSAGE = N_(
    "Invalid ntfy topic: only letters, digits, '.', '_' and '-' are allowed, at most "
    "100 characters. Enter the topic name, not its URL."
)


def normalize_ntfy_topic(topic: Optional[str]) -> str:
    """The topic without surrounding blanks and slashes, which older rows still carry."""
    return (topic or "").strip().strip("/")


def is_valid_ntfy_topic(topic: str) -> bool:
    return _NTFY_TOPIC_RE.fullmatch(topic) is not None


def has_unsafe_url_characters(url: str) -> bool:
    """A backslash, whitespace or a control character anywhere in the URL. No valid URL
    contains one, and URL parsers disagree about what they mean."""
    return any(
        ch == "\\" or ch.isspace() or unicodedata.category(ch) in ("Cc", "Cf")
        for ch in url
    )
