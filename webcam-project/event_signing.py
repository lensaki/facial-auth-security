"""HMAC-SHA256 signing for UDP security events (stdlib only).

Every sender calls sign_event() before sendto(); the security monitor runs
every packet through EventVerifier.verify() before trusting it.

What this gives us:
  * authenticity/integrity - only holders of the shared key can produce a valid
    "hmac", and changing any field afterwards invalidates it
  * replay protection      - each event carries a random nonce and a send time;
    the verifier rejects a nonce it has seen and events that are too old
What it does NOT give us: confidentiality. The JSON is still plain text.
"""
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

DEFAULT_KEY_FILE = Path(__file__).resolve().parent / "event_key.bin"
KEY_ENV_VAR = "FACEAUTH_EVENT_KEY_FILE"   # override the key location (tests)
KEY_BYTES = 32
MAX_FUTURE_SKEW = 5.0                     # tolerated clock difference, seconds


def key_path():
    return Path(os.environ.get(KEY_ENV_VAR) or DEFAULT_KEY_FILE)


def load_key():
    """Return the shared secret, creating it on first use.

    The file is created with O_EXCL, so if several processes start at once only
    one of them writes it; the others simply read the winner's key.
    """
    path = key_path()
    for _ in range(50):
        try:
            data = path.read_bytes()
            if len(data) >= KEY_BYTES:
                return data
        except FileNotFoundError:
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                pass            # someone else just created it; read it next loop
            else:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(secrets.token_bytes(KEY_BYTES))
        time.sleep(0.02)        # file exists but the writer has not finished yet
    raise RuntimeError(f"could not load event key from {path}")


def _canonical(event):
    """Stable JSON text so sender and receiver MAC exactly the same bytes."""
    return json.dumps(event, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_hmac(event, key):
    body = {k: v for k, v in event.items() if k != "hmac"}
    return hmac.new(key, _canonical(body), hashlib.sha256).hexdigest()


def sign_event(event, key=None):
    """Return the event as UTF-8 JSON bytes with nonce, sent_at and hmac added."""
    signed = dict(event)
    signed["nonce"] = secrets.token_hex(16)
    signed["sent_at"] = time.time()
    signed["hmac"] = compute_hmac(signed, key or load_key())
    return json.dumps(signed, separators=(",", ":")).encode("utf-8")


class EventVerifier:
    """Checks packets; remembers recent nonces to catch replays."""

    def __init__(self, max_age=30, key=None):
        self.max_age = max_age
        self.key = key or load_key()
        self.seen = {}          # nonce -> sent_at, pruned to the last max_age seconds

    def verify(self, raw):
        """Return (status, event): "ok", "forged", "replayed" or "malformed".

        On failure `event` is the decoded (untrusted) dict if there was one.
        """
        try:
            event = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, AttributeError):
            return "malformed", None
        if not isinstance(event, dict):
            return "malformed", None

        # 1. Authenticity + integrity (constant-time compare).
        claimed = event.get("hmac")
        if not isinstance(claimed, str):
            return "forged", event
        if not hmac.compare_digest(claimed, compute_hmac(event, self.key)):
            return "forged", event

        # 2. Freshness: the timestamp is covered by the HMAC, so it can be trusted.
        now = time.time()
        sent_at, nonce = event.get("sent_at"), event.get("nonce")
        if (isinstance(sent_at, bool) or not isinstance(sent_at, (int, float))
                or not isinstance(nonce, str)):
            return "forged", event
        if now - sent_at > self.max_age or sent_at - now > MAX_FUTURE_SKEW:
            return "replayed", event

        # 3. Uniqueness: forget old nonces (they'd fail the age check anyway).
        for old in [n for n, t in self.seen.items() if now - t > self.max_age]:
            del self.seen[old]
        if nonce in self.seen:
            return "replayed", event
        self.seen[nonce] = sent_at
        return "ok", event
