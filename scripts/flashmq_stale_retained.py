"""Lists — and with --delete removes — retained messages FlashMQ stores for vehicles
this server no longer has.

FlashMQ hides a revoked publisher's retained messages but keeps them, so data of
vehicles deleted before the retained purge existed can only be found in its
`retained.db` (format v3/v4). The file is saved periodically and may lag the broker.
Deletion goes through the broker as an empty retained publish by the purge account.

Run as root (the file is 0600) with the checkout's venv:

    sudo /opt/pyOVMS/.venv/bin/python /opt/pyOVMS/scripts/flashmq_stale_retained.py [--delete]
"""

import argparse
import collections
import os
import struct
import sys
from pathlib import Path
from typing import Iterator, Tuple

# The checkout this script lives in: `app` is imported from it, and `.env` and a
# relative DATABASE_URL are read relative to the working directory.
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

import app.services.charge_logger.models  # noqa: E402,F401  (Vehicle's relationships name its models)
from app.database import SessionLocal  # noqa: E402
from app.services import mqtt_retained_purge as purge  # noqa: E402

MAGIC_LENGTH = 32
HASH_SIZE = 64
RESERVED_SIZE = 64
SUPPORTED = (b"FlashMQRetainedDBv3", b"FlashMQRetainedDBv4")


def _read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    value, shift = 0, 0
    while True:
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7


def retained_topics(path: str) -> Iterator[Tuple[str, str]]:
    """(topic, publisher username) of every message in a FlashMQ retained.db."""
    with open(path, "rb") as fh:
        data = fh.read()
    magic = data[:MAGIC_LENGTH].rstrip(b"\0")
    if magic not in SUPPORTED:
        raise SystemExit(f"{path}: unsupported format {magic!r}")
    pos = MAGIC_LENGTH + HASH_SIZE
    if magic.endswith(b"v4"):
        pos += 8  # time the file was saved
    (count,) = struct.unpack_from(">I", data, pos)
    pos += 4 + RESERVED_SIZE
    for _ in range(count):
        if magic.endswith(b"v4"):
            _fixed_header, _age, packet_len = struct.unpack_from(">HII", data, pos)
            pos += 10
        else:
            _fixed_header, packet_len = struct.unpack_from(">HI", data, pos)
            pos += 6
        strings = []
        for _ in range(2):  # client id, username
            (length,) = struct.unpack_from(">I", data, pos)
            pos += 4
            strings.append(data[pos:pos + length].decode("utf-8", "replace"))
            pos += length
        packet = data[pos:pos + packet_len]
        pos += packet_len
        # PUBLISH: first byte, remaining length (varint), then the topic (uint16 + bytes).
        _remaining, at = _read_varint(packet, 1)
        (topic_len,) = struct.unpack_from(">H", packet, at)
        yield packet[at + 2:at + 2 + topic_len].decode("utf-8", "replace"), strings[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("retained_db", nargs="?", default="/var/lib/flashmq/retained.db")
    parser.add_argument("--delete", action="store_true",
                        help="clear the stale topics through the broker (default: only list them)")
    args = parser.parse_args()

    try:
        stored = list(retained_topics(args.retained_db))
    except PermissionError:
        print(f"{args.retained_db} is readable by root only (FlashMQ writes it 0600). "
              f"Run this with sudo, using the checkout's venv python.")
        return 1
    db = SessionLocal()
    try:
        known, usernames, vehicle_count = purge._known_owners(db)
    finally:
        db.close()
    orphans = purge.orphaned_prefixes((t for t, _ in stored), known, usernames)
    if orphans and vehicle_count == 0:
        print("The database has no vehicles; refusing to judge the broker's data against it.")
        return 1

    publishers = collections.defaultdict(set)
    for topic, username in stored:
        parts = topic.split("/")
        publishers["/".join(parts[:3])].add(username)
    print(f"{len(stored)} retained messages stored, {len(orphans)} stale prefixes:")
    for prefix, topics in sorted(orphans.items()):
        print(f"  {prefix}: {len(topics)} topics, published by {', '.join(sorted(publishers[prefix]))}")

    if not orphans or not args.delete:
        return 0
    if not purge.retained_purge.is_enabled():
        print("The purge account is not configured (MQTT_BACKEND_RETAIN_PURGE_PASS).")
        return 1
    topics = [t for prefix_topics in orphans.values() for t in prefix_topics]
    with purge._BrokerSession() as broker:
        cleared = broker.clear(topics)
    print(f"Cleared {len(cleared)} of {len(topics)} topics.")
    return 0 if len(cleared) == len(topics) else 1


if __name__ == "__main__":
    sys.exit(main())
