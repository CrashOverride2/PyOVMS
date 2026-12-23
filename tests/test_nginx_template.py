"""The reverse proxy template must not serve what lies beside the maps: an alias location
without the closing slash also matches `/maps../.env`.
"""
import re
from pathlib import Path

CONF = Path(__file__).resolve().parent.parent / "doc" / "reverse proxy" / "nginx.conf"


def test_every_aliased_location_ends_in_a_slash():
    # The blocks for optional services are commented out; people uncomment them.
    text = "\n".join(line.lstrip("# \t") for line in CONF.read_text().splitlines())
    blocks = re.findall(r"^location\s+(?:=\s+|\^~\s+)?(/\S*)\s*\{([^}]*)", text, re.M)
    aliased = [path for path, body in blocks if re.search(r"^alias\s", body, re.M)]
    assert aliased
    assert [path for path in aliased if not path.endswith("/")] == []
