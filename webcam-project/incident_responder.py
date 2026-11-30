"""Incident responder: act on alerts written by security_monitor.py.

Watches logs/suspicious_events.jsonl and, for each new alert, writes an alert
record (logs/alerts.jsonl), prints it, shows a Windows popup and, for
non-admin users, locks the account in accounts.json.  A byte offset kept in
logs/responder_state.json makes sure every alert is handled exactly once, even
across restarts.

    python incident_responder.py            # watch mode (default)
    python incident_responder.py --once     # process pending alerts and exit
    python incident_responder.py --replay   # start from the beginning of the file
"""
import argparse
import hashlib
import json
import os
import socket
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from threading import Thread
from event_signing import sign_event

BASE = Path(__file__).resolve().parent

# ---- Tunable rules --------------------------------------------------------
# rule name -> (severity, human readable reason)
RULES = {
    "suspected_spoof": ("high", "suspected spoof"),
    "repeated_failed_authentication": ("medium", "repeated failed authentication"),
    # Rejected UDP packets: alert only.  The claimed user is attacker-controlled,
    # so these rules must never be added to LOCKING_RULES.
    "forged_event": ("high", "forged security event"),
    "replayed_event": ("high", "replayed security event"),
}
# Rules that lock a (non-admin) account.  Remove a rule here to make it alert-only.
LOCKING_RULES = {"suspected_spoof", "repeated_failed_authentication"}
POLL_SECONDS = 1.0
SUSPICIOUS_EVENT = "suspicious_authentication_activity"
UDP_ADDRESS = ("127.0.0.1", 5005)   # same port the security monitor listens on
LOCK_PORT = 5006                    # single-instance guard (TCP, localhost)
HEAD_BYTES = 64                     # prefix hashed to detect a rotated file
# ---------------------------------------------------------------------------

STATE_NAME = "responder_state.json"
ALERTS_NAME = "alerts.jsonl"
SUSPICIOUS_NAME = "suspicious_events.jsonl"


def say(text):
    """print() that survives a closed or broken stdout pipe."""
    try:
        print(text, flush=True)
    except (OSError, ValueError):
        pass


def now_iso():
    return datetime.now().astimezone().isoformat()


def responder_running(port=LOCK_PORT):
    """True if another responder holds the single-instance port."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        probe.bind(("127.0.0.1", port))
    except OSError:
        return True
    finally:
        probe.close()
    return False


def acquire_instance_lock(port):
    """Bind the guard port; the OS frees it when the process dies. None if taken."""
    guard = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            guard.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        guard.bind(("127.0.0.1", port))
    except OSError:
        guard.close()
        return None
    return guard


# ---- accounts.json --------------------------------------------------------
def read_accounts(path):
    with open(path, encoding="utf-8-sig") as source:
        accounts = json.load(source)
    if not isinstance(accounts, dict):
        raise ValueError("accounts.json is invalid")
    return accounts


def write_atomic_json(path, data):
    path = Path(path)
    handle, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as output:
            json.dump(data, output, indent=2)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def find_user(accounts, user):
    """Return the exact account name for `user` (case-insensitive fallback) or None."""
    if not isinstance(user, str) or not user.strip():
        return None
    if user in accounts:
        return user
    matches = [name for name in accounts if name.casefold() == user.casefold()]
    return matches[0] if len(matches) == 1 else None


def lock_account(accounts_path, user, reason):
    """Lock `user`, re-reading accounts.json first.

    Returns (outcome, name): outcome is "locked", "already_locked", "admin" or "unknown".
    """
    try:
        accounts = read_accounts(accounts_path)
    except (OSError, ValueError):
        return "unknown", user
    name = find_user(accounts, user)
    if name is None or not isinstance(accounts[name], dict):
        return "unknown", user
    record = accounts[name]
    if record.get("role") == "admin":
        return "admin", name
    if record.get("locked"):
        return "already_locked", name
    accounts[name] = {**record, "locked": True, "locked_reason": reason,
                      "locked_at": now_iso()}
    write_atomic_json(accounts_path, accounts)
    return "locked", name


# ---- notifications --------------------------------------------------------
def popup(title, message):
    """Non-blocking Windows message box; silently skipped elsewhere."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        def show():
            # MB_ICONWARNING (0x30) | MB_SYSTEMMODAL (0x1000)
            ctypes.windll.user32.MessageBoxW(None, message, title, 0x30 | 0x1000)

        Thread(target=show, daemon=True).start()
    except Exception:
        pass


def send_udp(event):
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sender.sendto(sign_event(event), UDP_ADDRESS)
    except OSError:
        pass
    finally:
        sender.close()


def append_json_line(path, event):
    with open(path, "a", encoding="utf-8") as output:
        output.write(json.dumps(event, separators=(",", ":"), ensure_ascii=False) + "\n")


class Responder:
    def __init__(self, accounts_path, logs_dir, popups=True, udp=True):
        self.accounts_path = Path(accounts_path)
        self.logs = Path(logs_dir)
        self.source = self.logs / SUSPICIOUS_NAME
        self.alerts = self.logs / ALERTS_NAME
        self.state_path = self.logs / STATE_NAME
        self.popups = popups
        self.udp = udp
        self.offset = 0

    # -- state --
    def head_hash(self, length):
        try:
            with open(self.source, "rb") as source:
                return hashlib.sha256(source.read(length)).hexdigest()
        except OSError:
            return ""

    def load_state(self):
        try:
            with open(self.state_path, encoding="utf-8") as source:
                state = json.load(source)
            return int(state["offset"]), int(state.get("head_len", 0)), state.get("head", "")
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def save_state(self):
        head_len = min(HEAD_BYTES, self.offset)
        write_atomic_json(self.state_path, {
            "file": SUSPICIOUS_NAME, "offset": self.offset, "head_len": head_len,
            "head": self.head_hash(head_len) if head_len else "",
        })

    def start(self, replay=False):
        self.logs.mkdir(parents=True, exist_ok=True)
        state = None if replay else self.load_state()
        if replay:
            self.offset = 0
        elif state is None:
            # First run: skip historical alerts, start after the last complete line.
            try:
                data = self.source.read_bytes()
                self.offset = data.rfind(b"\n") + 1
            except OSError:
                self.offset = 0
        else:
            self.offset = state[0]
        self.save_state()

    # -- processing --
    def check_rotation(self):
        """Reset the offset if the file was truncated or replaced."""
        try:
            size = self.source.stat().st_size
        except OSError:
            if self.offset:
                self.offset = 0
                self.save_state()
            return False
        stored = self.load_state()
        rotated = size < self.offset
        if not rotated and stored and stored[1] and self.head_hash(stored[1]) != stored[2]:
            rotated = True
        if rotated:
            say("suspicious_events.jsonl was rotated or truncated; restarting at its beginning")
            self.offset = 0
            self.save_state()
        return True

    def process_pending(self):
        """Handle all new complete lines; returns the number of alerts handled."""
        if not self.check_rotation():
            return 0
        try:
            with open(self.source, "rb") as source:
                source.seek(self.offset)
                data = source.read()
        except OSError:
            return 0
        handled = 0
        position = 0
        while True:
            end = data.find(b"\n", position)
            if end < 0:
                break  # partial last line: wait for the rest
            line = data[position:end]
            position = end + 1
            self.offset += len(line) + 1
            if self.handle_line(line):
                handled += 1
            self.save_state()
        return handled

    def handle_line(self, line):
        try:
            event = json.loads(line)
        except (UnicodeDecodeError, ValueError):
            return False
        if (not isinstance(event, dict) or event.get("event") != SUSPICIOUS_EVENT
                or event.get("rule") not in RULES):
            return False
        self.respond(event)
        return True

    def respond(self, event):
        rule = event["rule"]
        severity, reason = RULES[rule]
        user = event.get("user")
        action, note = "alert_only", None
        shown = user if isinstance(user, str) and user.strip() else "unknown user"
        if rule in LOCKING_RULES:
            try:
                outcome, name = lock_account(self.accounts_path, user, reason)
            except OSError as exc:
                outcome, name, note = "error", user, f"could not lock account: {exc}"
            if outcome == "locked":
                action = "account_locked"
            elif outcome == "admin":
                note = "admin account is never locked"
            elif outcome == "already_locked":
                note = "account already locked"
            elif outcome == "unknown":
                note = "unknown user"
            if outcome in ("locked", "admin", "already_locked"):
                shown = name
        else:
            note = "rule is alert-only"

        alert = {"timestamp": now_iso(), "severity": severity, "user": user, "rule": rule,
                 "action": action, "reason": reason, "source_event": event}
        if note:
            alert["note"] = note
        try:
            append_json_line(self.alerts, alert)
        except OSError as exc:
            say(f"Could not write alerts.jsonl: {exc}")
        outcome_text = "account locked" if action == "account_locked" else (
            f"alert only ({note})" if note else "alert only")
        message = f"{reason} for {shown} -> {outcome_text}"
        say(f"[ALERT][{severity.upper()}] {message}")
        if action == "account_locked" and self.udp:
            send_udp({"event": "account_locked", "timestamp": alert["timestamp"],
                      "username": user, "rule": rule, "reason": reason})
        if self.popups:
            popup(f"Security alert ({severity})", message)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Respond to suspicious authentication alerts.")
    parser.add_argument("--once", action="store_true", help="process pending alerts and exit")
    parser.add_argument("--replay", action="store_true",
                        help="ignore saved state and process the file from the beginning")
    parser.add_argument("--no-popup", action="store_true", help="disable Windows popups")
    parser.add_argument("--no-udp", action="store_true", help="do not send account_locked UDP events")
    parser.add_argument("--accounts", default=str(BASE / "accounts.json"), help="accounts.json path")
    parser.add_argument("--logs-dir", default=str(BASE / "logs"), help="logs directory")
    parser.add_argument("--lock-port", type=int, default=LOCK_PORT,
                        help="single-instance guard port (0 disables the guard)")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    guard = None
    if not args.once and args.lock_port:
        guard = acquire_instance_lock(args.lock_port)
        if guard is None:
            say("Incident responder is already running.")
            return 0
    responder = Responder(args.accounts, args.logs_dir, popups=not args.no_popup,
                          udp=not args.no_udp)
    try:
        responder.start(replay=args.replay)
        if args.once:
            responder.process_pending()
            return 0
        say("Incident responder watching logs/suspicious_events.jsonl")
        while True:
            responder.process_pending()
            time.sleep(POLL_SECONDS)
    except KeyboardInterrupt:
        say("Incident responder stopped.")
        return 0
    finally:
        if guard is not None:
            guard.close()


if __name__ == "__main__":
    raise SystemExit(main())
