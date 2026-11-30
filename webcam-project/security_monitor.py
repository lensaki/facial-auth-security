import json
import socket
import time
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path

from event_signing import EventVerifier


BASE = Path(__file__).resolve().parent
LOGS = BASE / "logs"
EVENTS_FILE = LOGS / "authentication_events.jsonl"
SUSPICIOUS_FILE = LOGS / "suspicious_events.jsonl"
STATISTICS_FILE = LOGS / "auth_statistics.json"
UDP_ADDRESS = ("127.0.0.1", 5005)
WINDOW_SECONDS = 30
FAILURE_LIMIT = 3
FAILURE_RESULTS = ("unknown", "wrong_identity", "spoof", "liveness_unavailable")


def is_authentication(event):
    return event.get("event") == "recognition_attempt" and event.get("mode") == "authentication"


def new_counts():
    return {
        "total_attempts": 0,
        "successful_attempts": 0,
        "failed_attempts": 0,
    }


def new_statistics():
    return {"overall": new_counts(), "users": {}}


def update_statistics(statistics, event):
    result = event.get("result")
    if not is_authentication(event) or result not in ("recognized", *FAILURE_RESULTS):
        return

    counters = [statistics["overall"]]
    user = event.get("requested_user")
    if isinstance(user, str) and user.strip():
        if user not in statistics["users"]:
            statistics["users"][user] = new_counts()
        counters.append(statistics["users"][user])

    for counts in counters:
        counts["total_attempts"] += 1
        if result == "recognized":
            counts["successful_attempts"] += 1
        else:
            counts["failed_attempts"] += 1


def read_events():
    try:
        events_file = EVENTS_FILE.open("rb")
    except FileNotFoundError:
        return
    with events_file:
        for line in events_file:
            try:
                event = json.loads(line)
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
            if isinstance(event, dict):
                yield event


def load_statistics():
    statistics = new_statistics()
    for event in read_events():
        update_statistics(statistics, event)
    return statistics


def counts_with_rates(counts):
    total = counts["total_attempts"]
    success_rate = counts["successful_attempts"] / total if total else 0
    failure_rate = counts["failed_attempts"] / total if total else 0
    return {
        **counts,
        "success_rate": round(success_rate, 4),
        "failure_rate": round(failure_rate, 4),
    }


def write_statistics(statistics):
    report = {
        "overall": counts_with_rates(statistics["overall"]),
        "users": {
            user: counts_with_rates(counts)
            for user, counts in statistics["users"].items()
        },
    }
    temporary = STATISTICS_FILE.with_suffix(".json.tmp")
    with temporary.open("w", encoding="utf-8") as statistics_file:
        json.dump(report, statistics_file, indent=2)
        statistics_file.write("\n")
    temporary.replace(STATISTICS_FILE)


def append_json_line(path, event):
    with path.open("a", encoding="utf-8") as output_file:
        output_file.write(json.dumps(event, separators=(",", ":"), ensure_ascii=False))
        output_file.write("\n")


def record_failed_attempt(event, failures):
    user = event.get("requested_user")
    if (not is_authentication(event) or event.get("result") not in FAILURE_RESULTS
            or not isinstance(user, str) or not user.strip()):
        return

    now = time.monotonic()
    user_failures = failures[user]
    while user_failures and now - user_failures[0] > WINDOW_SECONDS:
        user_failures.popleft()
    user_failures.append(now)

    if len(user_failures) >= FAILURE_LIMIT:
        alert = {
            "timestamp": datetime.now().astimezone().isoformat(),
            "event": "suspicious_authentication_activity",
            "user": user,
            "rule": "repeated_failed_authentication",
            "failure_count": FAILURE_LIMIT,
            "window_seconds": WINDOW_SECONDS,
        }
        append_json_line(SUSPICIOUS_FILE, alert)
        print(f"Suspicious activity detected for {user}: 3 failed attempts within 30 seconds")
        user_failures.clear()


def record_suspected_spoof(event, reported_attempts):
    session_id = event.get("session_id")
    attempt_id = event.get("attempt_id")
    attempt = None
    if isinstance(session_id, str) and session_id and type(attempt_id) is int:
        attempt = (session_id, attempt_id)
        if attempt in reported_attempts:
            return

    alert = {
        "timestamp": event.get("timestamp") or datetime.now().astimezone().isoformat(),
        "event": "suspicious_authentication_activity",
        "rule": "suspected_spoof",
        "user": event.get("requested_user") or event.get("logged_by"),
        "mode": event.get("mode"),
        "session_id": session_id,
        "attempt_id": attempt_id,
        "face_index": event.get("face_index"),
        "identity": event.get("identity"),
        "similarity": event.get("similarity"),
        "liveness_score": event.get("liveness_score"),
    }
    append_json_line(SUSPICIOUS_FILE, alert)
    if attempt is not None:
        reported_attempts.add(attempt)
    print("Suspected spoof attempt detected")


REJECT_RULES = {"forged": "forged_event", "replayed": "replayed_event",
                "malformed": "malformed_event"}
REJECT_REASONS = {
    "forged": "missing or invalid HMAC signature",
    "replayed": "nonce already seen or timestamp outside the allowed window",
    "malformed": "packet is not valid UTF-8 JSON object",
}
SIGNING_FIELDS = ("nonce", "sent_at", "hmac")


def record_rejected_packet(status, claimed, address):
    """Log a packet that failed verification. It is never treated as an auth event."""
    source = f"{address[0]}:{address[1]}" if address else "unknown"
    user = None
    if isinstance(claimed, dict):
        for field in ("username", "requested_user", "user"):
            if isinstance(claimed.get(field), str) and claimed[field].strip():
                user = claimed[field]   # untrusted: just what the sender claimed
                break
    alert = {
        "timestamp": datetime.now().astimezone().isoformat(),
        "event": "suspicious_authentication_activity",
        "rule": REJECT_RULES[status],
        "user": user,
        "source": source,
        "reason": REJECT_REASONS[status],
    }
    append_json_line(SUSPICIOUS_FILE, alert)
    print(f"[REJECTED] {status} event from {source}", flush=True)


def process_packet(packet, statistics, failures, reported_spoof_attempts,
                   verifier=None, address=None):
    # Verify first: only authentic, fresh, non-replayed packets get processed.
    status, event = (verifier or default_verifier()).verify(packet)
    if status != "ok":
        record_rejected_packet(status, event, address)
        return

    if event.get("event") != "recognition_attempt":
        return
    for field in SIGNING_FIELDS:   # keep the logs identical to the pre-signing format
        event.pop(field, None)

    append_json_line(EVENTS_FILE, event)
    if is_authentication(event):
        update_statistics(statistics, event)
        write_statistics(statistics)

    result = event.get("result")
    if result == "recognized":
        identity = event.get("identity")
        name = identity if isinstance(identity, str) and identity else "Unknown"
        print(f"Face detected: {name}")
    elif result == "unknown":
        print("Face detected: Unknown")

    elif result == "spoof":
        record_suspected_spoof(event, reported_spoof_attempts)
    record_failed_attempt(event, failures)


_verifier = None


def default_verifier():
    global _verifier
    if _verifier is None:
        _verifier = EventVerifier()
    return _verifier


def main():
    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            udp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        udp_socket.bind(UDP_ADDRESS)
        LOGS.mkdir(parents=True, exist_ok=True)
        EVENTS_FILE.touch(exist_ok=True)
        SUSPICIOUS_FILE.touch(exist_ok=True)
        statistics = load_statistics()
        write_statistics(statistics)
        verifier = default_verifier()
        failures = defaultdict(deque)
        reported_spoof_attempts = set()
        print("Security monitor listening on UDP 127.0.0.1:5005", flush=True)
        while True:
            packet, address = udp_socket.recvfrom(65535)
            process_packet(packet, statistics, failures, reported_spoof_attempts,
                           verifier, address)
    except KeyboardInterrupt:
        pass
    finally:
        udp_socket.close()


if __name__ == "__main__":
    main()
