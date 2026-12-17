"""Pure audit calculation shared by the coordinator and isolated interpreters.

Keep this module standard-library-only; it must never import Pulpo writers.
"""
from hashlib import sha256
import json
import sys


def digest_body(key):
    """Expected digest of an audit record body, hashed from stored bytes.

    `payload_json` MUST be the canonical JSON produced by `_canonical`
    (sorted keys, compact separators, ASCII escapes). Every in-repo
    writer stores exactly that (SQLiteKernelState._append_many, the
    custody evidence projection), and verify_rows only ever hands this
    function keys built from stored rows. The canonical body keys sort
    as event < payload < previous_hash < timestamp_ns, so the body
    bytes are assembled from the stored payload bytes with no re-parse
    and no re-dump — the digest step drops from ~4.0 us/row to ~2.3
    us/row (Beta M9). The small scalars are still dumped per field, so
    their encoding is exactly the canonical one for any JSON value.

    A row whose stored payload JSON is not canonical fails
    verification (fail closed) instead of being silently normalized:
    the hash is computed over the bytes as stored, and a digest taken
    over canonicalized bytes would not match. No in-repo writer can
    produce such a row. This is pinned by
    tests/test_memory_first_byte_identity.py.
    """
    event, payload_json, previous_hash, timestamp_ns = key
    body = (
        b'{"event":' + json.dumps(event).encode()
        + b',"payload":' + payload_json.encode()
        + b',"previous_hash":' + json.dumps(previous_hash).encode()
        + b',"timestamp_ns":' + json.dumps(timestamp_ns).encode()
        + b'}'
    )
    return sha256(body).hexdigest()


if __name__ == "__main__":
    for line in sys.stdin:
        print(json.dumps([digest_body(key) for key in json.loads(line)]), flush=True)
